package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// DBFinding is a row in the standalone findings table. It persists across task
// deletion unless the caller explicitly requests related finding cleanup.
type DBFinding struct {
	ExportCaseID    int64 // transient unified-export identity, never a finding handle
	ExportMemberIDs []int64

	TrafficCount          int
	EvidenceVersion       int64
	ReportEvidenceVersion int64
	TrafficBindings       []FindingTrafficBinding // populated only for export

	ID                   int64
	TaskID               *int64
	NodeID               *int64
	VulnClass            string
	Name                 string // 漏洞名称(可读标题);为空时前端回退展示 VulnClass
	Severity             string
	CVSS4Vector          string
	CVSS4Score           *float64
	CVSS4Nomenclature    string
	Summary              string
	Evidence             string
	Worker               string
	AssetIDs             []int64
	Status               string
	Remark               string // 人工备注
	Report               string // 详细报告(Markdown);仅 GetFinding 填充,列表查询不带
	ReportConversationID *int64 `json:"report_conversation_id,omitempty"`
	CreatedAt            time.Time
	TaskDescription      string // populated via LEFT JOIN on tasks
	// SRC 收录裁决（与技术复现分开）。unevaluated/eligible/rejected/needs_review。
	IntakeStatus string `json:"intake_status"`
	IntakeReason string `json:"intake_reason,omitempty"`
	// 关联的 CVE 编号（模型上报时给了才有）与它的「在野利用」标记：标记是读的时候按离线漏洞库现查的，跟着目录走。
	CVE      string `json:"cve,omitempty"`
	KEV      bool   `json:"kev,omitempty"`
	KEVAdded string `json:"kev_added,omitempty"`
}

// SRC 收录裁决状态（findings.intake_status）。
const (
	IntakeUnevaluated = "unevaluated"  // 未评审（登记默认）
	IntakeEligible    = "eligible"     // 符合收录，可提交
	IntakeRejected    = "rejected"     // 平台不收/影响不足
	IntakeNeedsReview = "needs_review" // 证据不足，待人工
)

// ValidIntakeStatus reports whether s is an accepted intake_status value.
func ValidIntakeStatus(s string) bool {
	switch s {
	case IntakeEligible, IntakeRejected, IntakeNeedsReview, IntakeUnevaluated:
		return true
	}
	return false
}

// ListUnevaluatedFindingIDs 返回待收录裁决的 finding ID（新→旧，带上限），
// 供启动扫尾重评。schema 默认 intake_status='unevaluated'（NOT NULL），
// 已有任何裁决（含 needs_review 人工队列）的行不进队列——机器不覆盖人工。
func (d *DB) ListUnevaluatedFindingIDs(limit int) ([]int64, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`SELECT id FROM findings WHERE intake_status=$1 ORDER BY id DESC LIMIT $2`,
		IntakeUnevaluated, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Finding triage states (findings.status).
const (
	FindingPending       = "pending"        // 待处理
	FindingInProgress    = "in_progress"    // 处理中
	FindingConfirmed     = "confirmed"      // 已确认(真实漏洞,未修复)
	FindingResolved      = "resolved"       // 已处理
	FindingFixed         = "fixed"          // 已修复
	FindingFalsePositive = "false_positive" // 误报
	FindingIgnored       = "ignored"        // 忽略
	FindingDuplicate     = "duplicate"      // 重复
	FindingRiskAccepted  = "risk_accepted"  // 风险接受
)

// ValidFindingStatus reports whether s is a known triage state.
func ValidFindingStatus(s string) bool {
	switch s {
	case FindingPending, FindingInProgress, FindingConfirmed, FindingResolved, FindingFixed,
		FindingFalsePositive, FindingIgnored, FindingDuplicate, FindingRiskAccepted:
		return true
	}
	return false
}

// Finding severity levels (findings.severity).
const (
	SeverityCritical = "critical" // 严重
	SeverityHigh     = "high"     // 高
	SeverityMedium   = "medium"   // 中
	SeverityLow      = "low"      // 低
)

// ValidSeverity reports whether s is a known severity level.
func ValidSeverity(s string) bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow:
		return true
	}
	return false
}

// MaxFindingRemarkRunes is the maximum rune count allowed for a finding remark.
const MaxFindingRemarkRunes = 2000

// AddFinding inserts a finding into the standalone findings table. taskID and
// nodeID may be 0 (stored as NULL). name may be "" (frontend falls back to
// vulnclass). Returns the new finding id.
func (d *DB) AddFinding(taskID, nodeID int64, vulnclass, name, severity, summary, evidence, worker string, assetIDs []int64) (int64, error) {
	aidsJSON, _ := json.Marshal(assetIDs)
	if assetIDs == nil {
		aidsJSON = []byte("[]")
	}
	var tid, nid *int64
	if taskID > 0 {
		tid = &taskID
	}
	if nodeID > 0 {
		nid = &nodeID
	}
	var id int64
	err := d.QueryRow(
		`INSERT INTO findings (task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
		tid, nid, vulnclass, name, severity, summary, evidence, worker, string(aidsJSON),
	).Scan(&id)
	if err == nil {
		_ = d.InsertFindingEvent(&FindingEvent{FindingID: id, TaskID: taskID, Actor: worker, Kind: "created",
			ToValue: severity, Meta: map[string]any{"vulnclass": vulnclass, "name": name}})
	}
	return id, err
}

// FindingProvenance records "who produced this finding under which runtime
// conditions" on the row itself (see the findings provenance columns). Written
// once after AddFinding by the evidence store, which is the only place that
// holds the run-time attribution.
type FindingProvenance struct {
	FindingID     int64
	IntentID      int64
	ExplorationID int64
	AgentKey      string
	LLMProfile    string
	TaskMode      string
	SrcRulesSHA   string
}

// SetFindingProvenance stamps the provenance columns (best-effort, idempotent).
func (d *DB) SetFindingProvenance(p *FindingProvenance) error {
	_, err := d.Exec(`UPDATE findings SET intent_id=$2, exploration_id=$3, agent_key=$4, llm_profile=$5, task_mode=$6, src_rules_sha=$7 WHERE id=$1`,
		p.FindingID, nullIfZero(p.IntentID), nullIfZero(p.ExplorationID), p.AgentKey, p.LLMProfile, p.TaskMode, p.SrcRulesSHA)
	return err
}

// findingSelectCols is the column list (with task_description join) every finding
// list query selects, so scanFinding stays in sync across callers.
const findingSelectCols = `f.id, f.task_id, f.node_id, f.vulnclass, COALESCE(f.name, ''), f.severity, f.summary,
		f.evidence, f.worker, f.asset_ids, COALESCE(f.status, 'pending'), COALESCE(f.remark, ''), f.created_at,
	       COALESCE(t.description, '') AS task_description, f.evidence_version, f.report_evidence_version,
	(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id),
	COALESCE(f.intake_status, 'unevaluated'), COALESCE(f.intake_reason, ''),
	COALESCE(f.cvss4_vector, ''), f.cvss4_score, COALESCE(f.cvss4_nomenclature, ''),
	` + findingCVECols

// scanFindings materializes rows selected via findingSelectCols.
func scanFindings(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]*DBFinding, error) {
	var out []*DBFinding
	for rows.Next() {
		f := &DBFinding{}
		var aidsJSON string
		if err := rows.Scan(&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
			&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.Remark, &f.CreatedAt, &f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.TrafficCount,
			&f.IntakeStatus, &f.IntakeReason, &f.CVSS4Vector, &f.CVSS4Score, &f.CVSS4Nomenclature, &f.CVE, &f.KEV, &f.KEVAdded); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(aidsJSON), &f.AssetIDs)
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListFindings returns all findings (newest first), joined with task description.
// Kept for the dashboard's summary; the paginated 发现 page uses ListFindingsPage.
func (d *DB) ListFindings(limit int) ([]*DBFinding, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
		SELECT `+findingSelectCols+`
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		ORDER BY f.created_at DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}

// FindingFilter narrows a paginated findings query. Empty-string fields mean "no
// filter on that column". Sort is "severity" (severity desc, then time) or
// anything else (time only). TimeDirection defaults to newest first.
type FindingFilter struct {
	Severity      string // high | medium | low
	Status        string // pending | false_positive | ignored | resolved
	Intake        string // eligible | rejected | needs_review | unevaluated
	VulnClass     string
	TaskID        string // 任务 id(字符串形式;空/非法 = 不按任务筛选)
	Query         string // 名称/类型/摘要/证据/报告正文的模糊检索关键词
	Sort          string // "severity" | "time"
	TimeDirection string // "asc" | "desc"; applies to time, not the severity ranking
	From          string // RFC3339 timestamp, inclusive
	To            string // RFC3339 timestamp, inclusive
	// AssetScope 是资产树的节点 key(a:<id> / c:<id> / r:<domain> / __none__),
	// 选中一个节点等于选中它的整棵子树。空 = 不按资产筛选。
	AssetScope string

	// 下面三个由 applyAssetScope 从 AssetScope 解析而来,调用方不用设置。
	assetIDs  []int64 // 子树里所有资产 id
	assetNone bool    // 只要「未关联资产」的发现
	assetMiss bool    // 选中的节点在当前筛选下不存在 → 结果恒空
}

// timeOrder only returns SQL keywords from a fixed allowlist.
func (f FindingFilter) timeOrder() string {
	if f.TimeDirection == "asc" {
		return "ASC"
	}
	return "DESC"
}

// FindingUnassignedTask is the task filter sentinel for findings whose task is
// absent. That includes rows created without a task and rows retained after their
// originating task was deleted (the findings FK is ON DELETE SET NULL).
const FindingUnassignedTask = "__unassigned__"

// where builds the WHERE clause (shared by the page and count queries) plus its
// positional args. All values are parameterized; Query also escapes ILIKE
// wildcards so user input is always matched literally.
func (f FindingFilter) where() (string, []any) {
	var conds []string
	var args []any
	add := func(col, val string) {
		if val == "" {
			return
		}
		args = append(args, val)
		conds = append(conds, fmt.Sprintf("f.%s = $%d", col, len(args)))
	}
	add("severity", f.Severity)
	add("status", f.Status)
	add("vulnclass", f.VulnClass)
	// intake 过滤走 COALESCE（历史行为空 = unevaluated），四个值与
	// db.ValidIntakeStatus 对齐；非法值在 where() 层直接忽略（空串语义）。
	switch f.Intake {
	case IntakeEligible, IntakeRejected, IntakeNeedsReview, IntakeUnevaluated:
		args = append(args, f.Intake)
		conds = append(conds, fmt.Sprintf("COALESCE(f.intake_status,'unevaluated') = $%d", len(args)))
	}
	if from := strings.TrimSpace(f.From); from != "" {
		if parsed, err := time.Parse(time.RFC3339, from); err == nil {
			args = append(args, parsed)
			conds = append(conds, fmt.Sprintf("f.created_at >= $%d", len(args)))
		}
	}
	if to := strings.TrimSpace(f.To); to != "" {
		if parsed, err := time.Parse(time.RFC3339, to); err == nil {
			args = append(args, parsed)
			conds = append(conds, fmt.Sprintf("f.created_at <= $%d", len(args)))
		}
	}
	// task_id 是 bigint 列,按整数比较(不能走上面的文本 add);空/非法值忽略。
	if f.TaskID == FindingUnassignedTask {
		conds = append(conds, "(f.task_id IS NULL OR t.id IS NULL)")
	} else if tid, err := strconv.ParseInt(f.TaskID, 10, 64); err == nil && tid > 0 {
		args = append(args, tid)
		conds = append(conds, fmt.Sprintf("f.task_id = $%d", len(args)))
	}
	// 资产筛选:asset_ids 是 jsonb 数组,@> ANY(...) 能走 idx_findings_asset_ids。
	switch {
	case f.assetMiss:
		conds = append(conds, "FALSE")
	case f.assetNone:
		// 「未关联资产」= asset_ids 为空,或者里面的 id 一个都不在 assets 表里
		// (资产已被删除)。两类都进资产树的未关联桶,这里必须同样收下,否则桶上
		// 的计数会大于点开后能查到的条数。
		conds = append(conds, `(
			jsonb_array_length(COALESCE(f.asset_ids, '[]'::jsonb)) = 0
			OR NOT EXISTS (
				SELECT 1 FROM jsonb_array_elements_text(f.asset_ids) e(v)
				JOIN assets a ON a.id = e.v::bigint
			)
		)`)
	case len(f.assetIDs) > 0:
		args = append(args, assetIDContainments(f.assetIDs))
		conds = append(conds, fmt.Sprintf("f.asset_ids @> ANY($%d::jsonb[])", len(args)))
	}
	if query := strings.TrimSpace(f.Query); query != "" {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(query)
		args = append(args, "%"+escaped+"%")
		placeholder := fmt.Sprintf("$%d", len(args))
		conds = append(conds, fmt.Sprintf(`(
			COALESCE(f.name, '') ILIKE %s ESCAPE '\' OR
			f.vulnclass ILIKE %s ESCAPE '\' OR
			f.summary ILIKE %s ESCAPE '\' OR
			f.evidence ILIKE %s ESCAPE '\' OR
			COALESCE(f.remark, '') ILIKE %s ESCAPE '\' OR
			COALESCE(f.report, '') ILIKE %s ESCAPE '\'
		)`, placeholder, placeholder, placeholder, placeholder, placeholder, placeholder))
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// ListFindingsPage returns one page of findings matching the filter, plus the
// total count of matching rows (for the frontend pager). page is 1-based.
func (d *DB) ListFindingsPage(f FindingFilter, page, pageSize int) ([]*DBFinding, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	f, err := d.applyAssetScope(f)
	if err != nil {
		return nil, 0, err
	}
	where, args := f.where()

	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM findings f LEFT JOIN tasks t ON f.task_id=t.id`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	// Avoid overflowing (page-1)*pageSize for an arbitrarily large page number.
	// Once the requested page is beyond the exact count, no data query is needed.
	if total == 0 || page > (total-1)/pageSize+1 {
		return []*DBFinding{}, total, nil
	}

	order := "f.created_at " + f.timeOrder() + ", f.id DESC"
	if f.Sort == "severity" {
		// critical > high > medium > low > 其它, then the requested time direction.
		order = `CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, ` + order
	}
	pageArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	q := fmt.Sprintf(`
		SELECT %s
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id%s
		ORDER BY %s
		LIMIT $%d OFFSET $%d`, findingSelectCols, where, order, len(args)+1, len(args)+2)
	rows, err := d.Query(q, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, err := scanFindings(rows)
	return out, total, err
}

// FindingGroup is one task-level bucket in the global findings view. TaskID is
// nil for both findings that never had a task and findings retained after task
// deletion; those records intentionally share one "unassigned/deleted" bucket.
type FindingGroup struct {
	TaskID          *int64    `json:"task_id"`
	TaskName        string    `json:"task_name"` // 可选任务名称;空=未命名
	TaskDescription string    `json:"task_description"`
	TaskStatus      string    `json:"task_status"`
	TaskStopReason  string    `json:"task_stop_reason"`
	Count           int       `json:"count"`
	Critical        int       `json:"critical"`
	High            int       `json:"high"`
	Medium          int       `json:"medium"`
	Low             int       `json:"low"`
	LastFoundAt     time.Time `json:"last_found_at"`
}

// ListFindingGroups returns a page of task groups matching the same filters as
// ListFindingsPage. The group count and finding count are independent totals so
// clients can page groups without losing the exact export/selection count.
func (d *DB) ListFindingGroups(f FindingFilter, page, pageSize int) ([]FindingGroup, int, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 10
	}
	f, err := d.applyAssetScope(f)
	if err != nil {
		return nil, 0, 0, err
	}
	where, args := f.where()
	grouped := ` FROM findings f LEFT JOIN tasks t ON f.task_id=t.id` + where +
		` GROUP BY t.id, t.name, t.description, t.status, t.paused, t.queued, t.stop_reason`

	var groupTotal, findingTotal int
	countQuery := `SELECT COUNT(*), COALESCE(SUM(finding_count),0) FROM (` +
		`SELECT COUNT(*) AS finding_count` + grouped + `) grouped_findings`
	if err := d.QueryRow(countQuery, args...).Scan(&groupTotal, &findingTotal); err != nil {
		return nil, 0, 0, err
	}
	if groupTotal == 0 || page > (groupTotal-1)/pageSize+1 {
		return []FindingGroup{}, groupTotal, findingTotal, nil
	}

	order := "MAX(f.created_at) " + f.timeOrder() + ", t.id DESC NULLS LAST"
	if f.Sort == "severity" {
		order = `MAX(CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) DESC, ` + order
	}
	pageArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	query := fmt.Sprintf(`SELECT t.id, COALESCE(t.name,''), COALESCE(t.description,''), COALESCE(
		CASE
			WHEN t.status IN ('done','failed','timeout') THEN t.status
			WHEN t.queued THEN 'queued'
			WHEN t.paused THEN 'paused'
			ELSE t.status
		END, ''), COALESCE(t.stop_reason,''),
		COUNT(*),
		COUNT(*) FILTER (WHERE f.severity='critical'),
		COUNT(*) FILTER (WHERE f.severity='high'),
		COUNT(*) FILTER (WHERE f.severity='medium'),
		COUNT(*) FILTER (WHERE f.severity='low'),
		MAX(f.created_at)%s
		ORDER BY %s LIMIT $%d OFFSET $%d`, grouped, order, len(args)+1, len(args)+2)
	rows, err := d.Query(query, pageArgs...)
	if err != nil {
		return nil, 0, 0, err
	}
	defer rows.Close()
	groups := []FindingGroup{}
	for rows.Next() {
		var group FindingGroup
		var taskID sql.NullInt64
		if err := rows.Scan(&taskID, &group.TaskName, &group.TaskDescription, &group.TaskStatus, &group.TaskStopReason, &group.Count,
			&group.Critical, &group.High, &group.Medium, &group.Low, &group.LastFoundAt); err != nil {
			return nil, 0, 0, err
		}
		if taskID.Valid {
			id := taskID.Int64
			group.TaskID = &id
		}
		groups = append(groups, group)
	}
	return groups, groupTotal, findingTotal, rows.Err()
}

// ErrFindingOriginUnavailable means a retained finding no longer has a live
// owning task and finding node from which a follow-up intent can be derived.
var ErrFindingOriginUnavailable = errors.New("finding origin is no longer available")

// AddFindingFollowUpIntent atomically creates a priority-10 human intent from a
// live finding node, copies that finding's asset anchors, records the
// finding --derived_from--> intent lineage edge, and persists its audit activity.
// The returned activity is the committed row and can be broadcast as-is without
// calling AppendActivity again.
func (s *ExplorationStore) AddFindingFollowUpIntent(findingID, findingNodeID int64, description string, audit Activity) (int64, Activity, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, Activity{}, err
	}
	defer tx.Rollback()

	var liveNodeID int64
	err = tx.QueryRow(`SELECT n.id
		FROM findings f
		JOIN tasks t ON t.id=f.task_id
		JOIN exploration_nodes n ON n.id=f.node_id AND n.exploration_id=t.exploration_id
		WHERE f.id=$1 AND f.node_id=$2 AND t.exploration_id=$3 AND n.kind='finding'
		FOR SHARE OF f, t, n`, findingID, findingNodeID, s.expID).Scan(&liveNodeID)
	if err == sql.ErrNoRows {
		return 0, Activity{}, ErrFindingOriginUnavailable
	}
	if err != nil {
		return 0, Activity{}, err
	}

	anchors := []int64{}
	anchorRows, err := tx.Query(`SELECT asset_id FROM exploration_anchors WHERE node_id=$1 ORDER BY asset_id`, liveNodeID)
	if err != nil {
		return 0, Activity{}, err
	}
	for anchorRows.Next() {
		var assetID int64
		if err := anchorRows.Scan(&assetID); err != nil {
			anchorRows.Close()
			return 0, Activity{}, err
		}
		anchors = append(anchors, assetID)
	}
	if err := anchorRows.Err(); err != nil {
		anchorRows.Close()
		return 0, Activity{}, err
	}
	if err := anchorRows.Close(); err != nil {
		return 0, Activity{}, err
	}

	payload := map[string]any{
		"summary":                description,
		"source_finding_id":      findingID,
		"source_finding_node_id": liveNodeID,
	}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, Activity{}, err
	}
	var intentID int64
	if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
		VALUES ($1,'intent',$2,10,'open','human') RETURNING id`, s.expID, raw).Scan(&intentID); err != nil {
		return 0, Activity{}, err
	}
	if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id)
		SELECT $1, asset_id FROM exploration_anchors WHERE node_id=$2
		ON CONFLICT DO NOTHING`, intentID, liveNodeID); err != nil {
		return 0, Activity{}, err
	}
	if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
		VALUES ($1,$2,$3,$4)`, s.expID, liveNodeID, RelDerivedFrom, intentID); err != nil {
		return 0, Activity{}, err
	}

	audit.NodeID = &intentID
	if summary := strings.TrimSpace(audit.Summary); summary != "" {
		audit.Summary = fmt.Sprintf("%s #%d", summary, intentID)
	} else {
		audit.Summary = ""
	}
	metadata := audit.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	if err := tx.QueryRow(`
INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14)
RETURNING id, created_at`, s.expID, audit.NodeID, utf8Clean(audit.Worker), utf8Clean(audit.Kind), utf8Clean(audit.Tool), utf8Clean(audit.ToolUseID), audit.IsError,
		utf8Clean(audit.Summary), utf8Clean(audit.Detail), metadata, audit.InputTokens, audit.OutputTokens, audit.CacheReadTokens, audit.CacheWriteTokens).
		Scan(&audit.ID, &audit.CreatedAt); err != nil {
		return 0, Activity{}, err
	}
	audit.Metadata = metadata
	if err := tx.Commit(); err != nil {
		return 0, Activity{}, err
	}
	return intentID, audit, nil
}

// ListFindingsForExport returns findings for the 发现 page 导出功能，携带完整
// report 字段、不分页。ids 非空时按这批 finding id 精确导出(勾选导出),忽略
// filter;ids 为空时按 filter 导出(导出当前筛选/全部)。结果按严重等级降序、
// 再按时间倒序,与「导出汇总报告」的分组顺序一致。
func (d *DB) ListFindingsForExport(f FindingFilter, ids []int64) ([]*DBFinding, error) {
	return d.listFindingsForExport(f, ids, false)
}

// ListFindingsForSRCExport 仅导出已判定 eligible、报告非空且与当前证据版本一致，
// 并且未被人工忽略/标误报的发现。
func (d *DB) ListFindingsForSRCExport(f FindingFilter, ids []int64) ([]*DBFinding, error) {
	return d.listFindingsForExport(f, ids, true)
}

func (d *DB) listFindingsForExport(f FindingFilter, ids []int64, srcOnly bool) ([]*DBFinding, error) {
	const order = `ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC`
	cols := findingSelectCols + `, COALESCE(f.report, '')`

	// SRC 收录门禁：必须明确 eligible，且报告完整并匹配当前证据版本；
	// rejected/needs_review/unevaluated、空/过期报告及人工忽略/误报/重复均不进工单。
	srcCond := ``
	if srcOnly {
		srcCond = ` AND COALESCE(f.intake_status,'unevaluated') = 'eligible'
			AND BTRIM(COALESCE(f.report,'')) <> ''
			AND f.report_evidence_version = f.evidence_version
			AND COALESCE(f.status,'pending') NOT IN ('ignored','false_positive','duplicate')`
	}

	var q string
	var args []any
	if len(ids) > 0 {
		ph := make([]string, len(ids))
		for i, id := range ids {
			ph[i] = fmt.Sprintf("$%d", i+1)
			args = append(args, id)
		}
		q = `SELECT ` + cols + `
			FROM findings f
			LEFT JOIN tasks t ON f.task_id = t.id
			WHERE f.id IN (` + strings.Join(ph, ",") + `)` + srcCond + `
			` + order
	} else {
		scoped, err := d.applyAssetScope(f)
		if err != nil {
			return nil, err
		}
		where, wargs := scoped.where()
		if srcOnly {
			if where == "" {
				where = " WHERE 1=1"
			}
			where += srcCond
		}
		q = `SELECT ` + cols + `
			FROM findings f
			LEFT JOIN tasks t ON f.task_id = t.id` + where + `
			` + order
		args = wargs
	}

	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*DBFinding
	for rows.Next() {
		f := &DBFinding{}
		var aidsJSON string
		if err := rows.Scan(&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
			&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.Remark, &f.CreatedAt,
			&f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.TrafficCount,
			&f.IntakeStatus, &f.IntakeReason, &f.CVSS4Vector, &f.CVSS4Score, &f.CVSS4Nomenclature, &f.CVE, &f.KEV, &f.KEVAdded, &f.Report); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(aidsJSON), &f.AssetIDs)
		out = append(out, f)
	}
	return out, rows.Err()
}

// FindingStats is the whole-table aggregate powering the 发现 page's stat cards
// and vuln-class filter — computed server-side so it stays exact regardless of
// pagination.
type FindingStats struct {
	Distinct *FindingDistinctStats `json:"distinct,omitempty"`

	Total       int                 `json:"total"`
	Pending     int                 `json:"pending"`
	Critical    int                 `json:"critical"`
	High        int                 `json:"high"`
	Medium      int                 `json:"medium"`
	Low         int                 `json:"low"`
	VulnClasses []string            `json:"vulnclasses"`
	Tasks       []FindingTaskOption `json:"tasks"` // 有漏洞的任务(供「按任务」下拉)
	// Intake 漏斗：当前筛选口径下的收录裁决分布（漏斗计数条用）。
	IntakeEligible    int `json:"intake_eligible"`
	IntakeRejected    int `json:"intake_rejected"`
	IntakeNeedsReview int `json:"intake_needs_review"`
	IntakeUnevaluated int `json:"intake_unevaluated"`
}

// FindingTaskOption is one entry in the 发现 page's 任务 filter: a task that has at
// least one finding, with its description and finding count. Description is empty when
// the task has since been deleted (finding rows persist), so the frontend falls back to
// the id.
type FindingTaskOption struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"` // 可选任务名称;空=未命名
	Description string `json:"description"`
	Count       int    `json:"count"`
}

// FindingStats returns whole-table counts (by severity + pending) and the sorted
// set of distinct vuln classes.
func (d *DB) FindingStats() (*FindingStats, error) {
	st := &FindingStats{VulnClasses: []string{}, Tasks: []FindingTaskOption{}}
	err := d.QueryRow(`SELECT
		COUNT(*),
		COUNT(*) FILTER (WHERE status = 'pending'),
		COUNT(*) FILTER (WHERE severity = 'critical'),
		COUNT(*) FILTER (WHERE severity = 'high'),
		COUNT(*) FILTER (WHERE severity = 'medium'),
		COUNT(*) FILTER (WHERE severity = 'low')
		FROM findings`).Scan(&st.Total, &st.Pending, &st.Critical, &st.High, &st.Medium, &st.Low)
	if err != nil {
		return nil, err
	}
	rows, err := d.Query(`SELECT DISTINCT vulnclass FROM findings WHERE vulnclass <> '' ORDER BY vulnclass`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var vc string
		if err := rows.Scan(&vc); err != nil {
			return nil, err
		}
		st.VulnClasses = append(st.VulnClasses, vc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// 任务下拉:有漏洞的任务,带描述(任务删除后为空,前端回退 id)和条数,最新有漏洞的排前。
	trows, err := d.Query(`SELECT f.task_id, COALESCE(t.name, ''), COALESCE(t.description, ''), COUNT(*)
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.task_id IS NOT NULL
		GROUP BY f.task_id, t.name, t.description
		ORDER BY MAX(f.created_at) DESC`)
	if err != nil {
		return nil, err
	}
	defer trows.Close()
	for trows.Next() {
		var opt FindingTaskOption
		if err := trows.Scan(&opt.ID, &opt.Name, &opt.Description, &opt.Count); err != nil {
			return nil, err
		}
		st.Tasks = append(st.Tasks, opt)
	}
	if err := trows.Err(); err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	vulnclasses := make(map[string]bool, len(st.VulnClasses))
	for _, vulnclass := range st.VulnClasses {
		vulnclasses[vulnclass] = true
	}
	for _, aggregate := range archived {
		cold := aggregate.FindingStats
		st.Total += cold.Total
		st.Pending += cold.Pending
		st.Critical += cold.Critical
		st.High += cold.High
		st.Medium += cold.Medium
		st.Low += cold.Low
		for _, vulnclass := range cold.VulnClasses {
			if vulnclass != "" {
				vulnclasses[vulnclass] = true
			}
		}
	}
	st.VulnClasses = st.VulnClasses[:0]
	for vulnclass := range vulnclasses {
		st.VulnClasses = append(st.VulnClasses, vulnclass)
	}
	sort.Strings(st.VulnClasses)
	return st, nil
}

// FilteredFindingStats uses the same row and asset filters as the findings list.
// Options remain global so choosing a filter never removes other choices.
// Counts cover matching hot rows, exactly like ListFindingCases; archive-only
// aggregates cannot be filtered by record content and are not list results.
func (d *DB) FilteredFindingStats(filter FindingFilter) (*FindingStats, error) {
	st, err := d.FindingStats()
	if err != nil {
		return nil, err
	}
	filter, err = d.applyAssetScope(filter)
	if err != nil {
		return nil, err
	}
	where, args := filter.where()
	st.Distinct = new(FindingDistinctStats)
	err = d.QueryRow(`SELECT COUNT(*),
		COUNT(*) FILTER (WHERE f.status='pending'),
		COUNT(*) FILTER (WHERE f.severity='critical'),
		COUNT(*) FILTER (WHERE f.severity='high'),
		COUNT(*) FILTER (WHERE f.severity='medium'),
		COUNT(*) FILTER (WHERE f.severity='low'),
		COUNT(DISTINCT CASE WHEN m.case_id IS NULL THEN 'f:'||f.id ELSE 'c:'||m.case_id END),
		COUNT(*) FILTER (WHERE COALESCE(f.intake_status,'unevaluated')='eligible'),
		COUNT(*) FILTER (WHERE COALESCE(f.intake_status,'unevaluated')='rejected'),
		COUNT(*) FILTER (WHERE COALESCE(f.intake_status,'unevaluated')='needs_review'),
		COUNT(*) FILTER (WHERE COALESCE(f.intake_status,'unevaluated')='unevaluated')
		FROM findings f LEFT JOIN tasks t ON t.id=f.task_id
		LEFT JOIN finding_case_members m ON m.finding_id=f.id`+where, args...).Scan(
		&st.Total, &st.Pending, &st.Critical, &st.High, &st.Medium, &st.Low, &st.Distinct.Total,
		&st.IntakeEligible, &st.IntakeRejected, &st.IntakeNeedsReview, &st.IntakeUnevaluated)
	if err != nil {
		return nil, err
	}
	// Severity buckets describe matching original reports, not a folder's rating.
	st.Distinct.Reports = st.Total
	st.Distinct.Critical, st.Distinct.High = st.Critical, st.High
	st.Distinct.Medium, st.Distinct.Low = st.Medium, st.Low
	st.Distinct.Unassessed = st.Total - st.Critical - st.High - st.Medium - st.Low
	return st, nil
}

// GetFinding returns a single finding row (with task_description joined and the
// full Markdown report), or nil when no row has that id. Unlike the list queries
// it also selects `report` — that column is only needed on the detail page.
func (d *DB) GetFinding(id int64) (*DBFinding, error) {
	f := &DBFinding{}
	var aidsJSON string
	var reportConv sql.NullInt64
	err := d.QueryRow(`SELECT `+findingSelectCols+`, COALESCE(f.report, ''), f.report_conversation_id
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.id = $1`, id).Scan(
		&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
		&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.Remark, &f.CreatedAt,
		&f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.TrafficCount,
		&f.IntakeStatus, &f.IntakeReason, &f.CVSS4Vector, &f.CVSS4Score, &f.CVSS4Nomenclature, &f.CVE, &f.KEV, &f.KEVAdded, &f.Report, &reportConv)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(aidsJSON), &f.AssetIDs)
	if reportConv.Valid {
		f.ReportConversationID = &reportConv.Int64
	}
	if f.ReportConversationID == nil && strings.TrimSpace(f.Report) != "" {
		if resolved, resolveErr := d.ResolveFindingReportConversation(f.ID); resolveErr == nil {
			f.ReportConversationID = resolved
		}
	}
	return f, nil
}

func (d *DB) SetFindingReportConversationID(findingID, conversationID int64) error {
	_, err := d.Exec(`UPDATE findings SET report_conversation_id=$2 WHERE id=$1`, findingID, conversationID)
	return err
}

// ResolveFindingReportConversation backfills links for reports generated before
// report_conversation_id was persisted. Only an exact report title or the quoted
// finding_id in a report_finding tool result is an unambiguous source.
func (d *DB) ResolveFindingReportConversation(findingID int64) (*int64, error) {
	if reportConvMissed(findingID) {
		return nil, nil
	}
	idText := strconv.FormatInt(findingID, 10)
	rows, err := d.Query(`SELECT DISTINCT c.id FROM conversations c
WHERE c.agent_key='reporter' AND (
 c.title = '漏洞报告 · finding#' || $1 OR
 EXISTS (SELECT 1 FROM conversation_activities a
   WHERE a.conversation_id=c.id AND a.tool='report_finding' AND a.kind='tool_result'
     AND a.detail LIKE '%"finding_id":"' || $1 || '"%')
)
ORDER BY 1 LIMIT 2`, idText)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) != 1 {
		noteReportConvMiss(findingID)
		return nil, nil
	}
	if err := d.SetFindingReportConversationID(findingID, ids[0]); err != nil {
		return nil, err
	}
	return &ids[0], nil
}

// reportConvMisses avoids rescanning conversations after an unsuccessful lookup.
var reportConvMisses = struct {
	sync.Mutex
	seen map[int64]struct{}
}{seen: map[int64]struct{}{}}

const reportConvMissCap = 2048

func reportConvMissed(findingID int64) bool {
	reportConvMisses.Lock()
	defer reportConvMisses.Unlock()
	_, ok := reportConvMisses.seen[findingID]
	return ok
}

func noteReportConvMiss(findingID int64) {
	reportConvMisses.Lock()
	defer reportConvMisses.Unlock()
	if len(reportConvMisses.seen) >= reportConvMissCap {
		reportConvMisses.seen = map[int64]struct{}{}
	}
	reportConvMisses.seen[findingID] = struct{}{}
}

// DeleteFinding removes a finding entirely: the standalone findings row and its
// originating exploration node (kind='finding'), so it disappears from the findings
// list, the per-task 发现 Tab, and the exploration graph alike. Deleting the node
// cascades its edges + node_assets and nulls any activity referencing it. Returns
// rows affected (0 = no finding with that id).
func (d *DB) DeleteFinding(id int64) (n int64, err error) {
	err = d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, id, nil); err != nil {
			if errors.Is(err, ErrFindingNotFound) {
				return nil
			}
			return err
		}
		var nodeID sql.NullInt64
		if err := tx.QueryRow(`DELETE FROM findings WHERE id=$1 RETURNING node_id`, id).Scan(&nodeID); err != nil {
			return err
		}
		if nodeID.Valid {
			if _, err := tx.Exec(`DELETE FROM exploration_nodes WHERE id=$1 AND kind='finding'`, nodeID.Int64); err != nil {
				return err
			}
		}
		n = 1
		return nil
	})
	return
}

// DeleteFindings bulk-removes findings matching either an explicit id list
// (when ids is non-empty, ignoring f) or a FindingFilter (empty f = all
// findings). Like DeleteFinding, each deleted finding's originating
// exploration node (kind='finding') is also removed inside the same evidence
// transaction so the findings list, per-task 发现 Tab, and exploration graph
// stay consistent. Returns the number of findings deleted.
func (d *DB) DeleteFindings(ctx context.Context, f FindingFilter, ids []int64) (deleted int64, err error) {
	var scoped FindingFilter
	var uniqueIDs []int64
	if len(ids) > 0 {
		seen := make(map[int64]struct{}, len(ids))
		for _, id := range ids {
			if id <= 0 {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			uniqueIDs = append(uniqueIDs, id)
		}
		if len(uniqueIDs) == 0 {
			return 0, nil
		}
	} else {
		scoped, err = d.applyAssetScope(f)
		if err != nil {
			return 0, err
		}
	}

	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		deleted = 0
		var (
			rows *sql.Rows
			qerr error
		)
		if len(uniqueIDs) > 0 {
			rows, qerr = tx.QueryContext(ctx, `SELECT f.id, f.task_id FROM findings f WHERE f.id = ANY($1::bigint[]) ORDER BY f.id ASC`, uniqueIDs)
		} else {
			where, args := scoped.where()
			rows, qerr = tx.QueryContext(ctx, `SELECT f.id, f.task_id FROM findings f LEFT JOIN tasks t ON f.task_id = t.id`+where+` ORDER BY f.id ASC`, args...)
		}
		if qerr != nil {
			return qerr
		}
		var targetIDs []int64
		taskSet := map[int64]struct{}{}
		for rows.Next() {
			var id int64
			var taskID sql.NullInt64
			if err := rows.Scan(&id, &taskID); err != nil {
				rows.Close()
				return err
			}
			targetIDs = append(targetIDs, id)
			if taskID.Valid && taskID.Int64 > 0 {
				taskSet[taskID.Int64] = struct{}{}
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(targetIDs) == 0 {
			return nil
		}

		taskIDs := make([]int64, 0, len(taskSet))
		for tid := range taskSet {
			taskIDs = append(taskIDs, tid)
		}
		sort.Slice(taskIDs, func(i, j int) bool { return taskIDs[i] < taskIDs[j] })
		for _, tid := range taskIDs {
			if err := LockTaskEvidenceTx(tx, tid); err != nil {
				return err
			}
		}

		lockRows, err := tx.QueryContext(ctx, `SELECT id FROM findings WHERE id = ANY($1::bigint[]) ORDER BY id ASC FOR UPDATE`, targetIDs)
		if err != nil {
			return err
		}
		for lockRows.Next() {
		}
		if err := lockRows.Err(); err != nil {
			lockRows.Close()
			return err
		}
		if err := lockRows.Close(); err != nil {
			return err
		}

		delRows, err := tx.QueryContext(ctx, `DELETE FROM findings WHERE id = ANY($1::bigint[]) RETURNING node_id`, targetIDs)
		if err != nil {
			return err
		}
		var nodeIDs []int64
		for delRows.Next() {
			var nodeID sql.NullInt64
			if err := delRows.Scan(&nodeID); err != nil {
				delRows.Close()
				return err
			}
			deleted++
			if nodeID.Valid {
				nodeIDs = append(nodeIDs, nodeID.Int64)
			}
		}
		if err := delRows.Err(); err != nil {
			delRows.Close()
			return err
		}
		if err := delRows.Close(); err != nil {
			return err
		}
		if len(nodeIDs) > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM exploration_nodes WHERE id = ANY($1::bigint[]) AND kind='finding'`, nodeIDs); err != nil {
				return err
			}
		}
		return nil
	})
	return
}

// DeleteFindingsByTask removes all findings rows of a task. The originating
// exploration finding nodes are cascade-deleted separately when the task's
// exploration subgraph is dropped. Returns rows deleted.
func (d *DB) DeleteFindingsByTask(taskID int64) (int64, error) {
	res, err := d.Exec(`DELETE FROM findings WHERE task_id=$1`, taskID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetFindingStatus updates one finding's triage state. Returns rows affected.
//
// 底层 setter：只改状态、不登记推送事件。生产代码改状态请走
// SetFindingStatusWithNotify —— 直接调本函数会让「状态变更推送」静默失效。
// 保留它是为了让不关心通知的用例（参数校验、复测流程）能单独驱动状态。
func (d *DB) SetFindingStatus(id int64, status string) (int64, error) {
	// A manual status write clears intake_auto_ignored: from here on the
	// disposition is a human decision, which a later eligible reversal must
	// never undo.
	var from string
	err := d.QueryRow(`WITH old AS (SELECT status FROM findings WHERE id=$2)
UPDATE findings SET status=$1, intake_auto_ignored=false WHERE id=$2
RETURNING (SELECT status FROM old)`, status, id).Scan(&from)
	if err != nil {
		if err == sql.ErrNoRows {
			return 0, nil
		}
		return 0, err
	}
	_ = d.InsertFindingEvent(&FindingEvent{FindingID: id, Actor: "system", Kind: "status_changed", FromValue: from, ToValue: status})
	return 1, nil
}

// BatchSetFindingStatus 批量更新处置状态（复核工作流：把成片的 pending 一次
// confirmed/ignored/false_positive）。返回实际更新行数；调用方负责 status 合法性。
// BatchSetFindingStatus 批量更新处置状态，整批一个事务：状态、时间线与通知事件一起提交。
func (d *DB) BatchSetFindingStatus(ctx context.Context, ids []int64, status string) (int64, error) {
	var updated int64
	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		for _, id := range ids {
			_, _, changed, _, err := SetFindingStatusTx(ctx, tx, id, status)
			if err != nil {
				return err
			}
			if changed {
				updated++
			}
		}
		return nil
	})
	return updated, err
}

// SetFindingIntake 写入 SRC 收录裁决（独立字段）。actor 见 SetFindingIntakeBy。
func (d *DB) SetFindingIntake(id int64, status, reason string) error {
	return d.SetFindingIntakeBy(id, status, reason, "system")
}

// SetFindingIntakeBy writes the SRC intake decision with an explicit actor
// (auto_intake / user / …) for the disposition timeline. status 必须是
// eligible/rejected/needs_review/unevaluated 之一。联动规则：
//   - rejected：把 pending 置 ignored（平台不收=忽略，避免留在待提交池），
//     同时打上 intake_auto_ignored 标记——这是自动动作，不是人工决定；
//   - eligible：撤销上一步的自动忽略（intake_auto_ignored 且仍是 ignored 的
//     回退为 pending）。人工显式置的 ignored（无标记）永不回退。
func (d *DB) SetFindingIntakeBy(id int64, status, reason, actor string) error {
	_, missing, err := d.BatchSetFindingIntakeBy(context.Background(), []int64{id}, status, reason, actor)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return ErrFindingNotFound
	}
	return nil
}

// BatchSetFindingIntakeBy 批量写入 SRC 收录裁决；中途任何失败整批回滚。
func (d *DB) BatchSetFindingIntakeBy(ctx context.Context, ids []int64, status, reason, actor string) (int64, []int64, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()
	var updated int64
	var missing []int64
	for _, id := range ids {
		if err := SetFindingIntakeByTx(ctx, tx, id, status, reason, actor); err != nil {
			if errors.Is(err, ErrFindingNotFound) {
				missing = append(missing, id)
				continue
			}
			return 0, nil, err
		}
		updated++
	}
	return updated, missing, tx.Commit()
}

// SetFindingIntakeByTx 把裁决、状态联动与时间线一起放进调用方的事务。
func SetFindingIntakeByTx(ctx context.Context, tx *sql.Tx, id int64, status, reason, actor string) error {
	switch status {
	case IntakeEligible, IntakeRejected, IntakeNeedsReview, IntakeUnevaluated:
	default:
		return fmt.Errorf("bad intake_status: %s", status)
	}
	var from sql.NullString
	var taskID sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT intake_status, task_id FROM findings WHERE id=$1`, id).Scan(&from, &taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET intake_status=$1, intake_reason=$2, intake_decided_at=now() WHERE id=$3`, status, reason, id); err != nil {
		return err
	}
	switch status {
	case IntakeRejected:
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET status='ignored', intake_auto_ignored=true WHERE id=$1 AND status='pending'`, id); err != nil {
			return err
		}
	case IntakeEligible:
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET status='pending', intake_auto_ignored=false WHERE id=$1 AND status='ignored' AND intake_auto_ignored`, id); err != nil {
			return err
		}
	}
	_ = InsertFindingEventTx(tx, &FindingEvent{FindingID: id, TaskID: taskID.Int64, Actor: actor, Kind: "intake_changed",
		FromValue: from.String, ToValue: status, Meta: map[string]any{"reason": reason}})
	return nil
}

// SetFindingReportByNodeID sets the Markdown report on the standalone finding row
// whose node_id matches — report_finding returns that node id, so an agent tool
// can address the finding it just created. Returns rows affected (0 when no row).
func (d *DB) SetFindingReportByNodeID(nodeID int64, report string) (int64, error) {
	return d.SetFindingReportVersionByNodeID(context.Background(), nodeID, report, nil)
}

// setFindingCol updates one text column on the standalone finding row AND mirrors
// the new value into the originating exploration node's payload under jsonKey, so the
// per-task 发现 Tab (which reads the node payload, not this table) stays in sync.
// Returns rows affected (0 when no finding has that id); the node sync is best-effort.
// col and jsonKey MUST be trusted constants (they are interpolated into SQL) — never
// pass user input.
func (d *DB) setFindingCol(id int64, col, jsonKey, val string) (int64, error) {
	var nodeID *int64
	err := d.QueryRow(`UPDATE findings SET `+col+`=$1 WHERE id=$2 RETURNING node_id`, val, id).Scan(&nodeID)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if nodeID != nil {
		_, _ = d.Exec(`UPDATE exploration_nodes
			SET payload = jsonb_set(payload, '{`+jsonKey+`}', to_jsonb($1::text))
			WHERE id = $2`, val, *nodeID)
	}
	return 1, nil
}

// SetFindingSeverity updates one finding's severity (+ node payload sync). Returns
// rows affected (0 when no finding has that id).
func (d *DB) SetFindingSeverity(id int64, severity string) (int64, error) {
	return d.setFindingCol(id, "severity", "severity", severity)
}

// SetFindingName updates one finding's 漏洞名称 (+ node payload sync). Empty name is
// allowed — the frontend falls back to the vuln class for display.
func (d *DB) SetFindingName(id int64, name string) (int64, error) {
	return d.setFindingCol(id, "name", "name", name)
}

// SetFindingVulnClass updates one finding's 漏洞类别 (+ node payload sync).
func (d *DB) SetFindingVulnClass(id int64, vulnclass string) (int64, error) {
	return d.setFindingCol(id, "vulnclass", "vulnclass", vulnclass)
}

// SetFindingSummary updates one finding's summary (+ node payload sync).
func (d *DB) SetFindingSummary(id int64, summary string) (int64, error) {
	return d.setFindingCol(id, "summary", "summary", summary)
}

// SetFindingEvidence updates one finding's evidence text on the standalone findings row.
func (d *DB) SetFindingEvidence(id int64, evidence string) (int64, error) {
	res, err := d.Exec(`UPDATE findings SET evidence=$1 WHERE id=$2`, evidence, id)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetFindingReport updates one finding's Markdown report and aligns report_evidence_version
// with the current evidence_version so manual edits clear any stale-report warning.
func (d *DB) SetFindingReport(id int64, report string) (int64, error) {
	res, err := d.Exec(`UPDATE findings SET report=$1, report_evidence_version=evidence_version WHERE id=$2`, report, id)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetFindingRemark updates one finding's manual remark. Returns rows affected.
func (d *DB) SetFindingRemark(id int64, remark string) (int64, error) {
	remark = strings.TrimSpace(remark)
	if utf8.RuneCountInString(remark) > MaxFindingRemarkRunes {
		remark = string([]rune(remark)[:MaxFindingRemarkRunes])
	}
	res, err := d.Exec(`UPDATE findings SET remark=$1 WHERE id=$2`, remark, id)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// FindingMeta is the standalone-row data (id, triage state, anchored assets) the
// per-task view grafts onto its exploration-node findings.
type FindingMeta struct {
	TrafficCount int

	ID           int64
	Status       string
	IntakeStatus string
	Remark       string
	Evidence     string
	AssetIDs     []int64
}

// FindingMetaByNodeID maps a task's finding node ids to their standalone-row
// metadata (status + anchored asset ids) via the asset store, so callers holding
// only an AssetStore (e.g. the agent ToolSet) can reach it without a raw *DB.
func (a *AssetStore) FindingMetaByNodeID(taskID int64) (map[int64]FindingMeta, error) {
	return a.db.FindingMetaByNodeID(taskID)
}

// FindingMetaByNodeID maps a task's finding node ids to their standalone-row
// metadata, so the per-task view (which reads exploration nodes) can show and
// edit the same status — and the same anchored assets — as the global 发现 page.
func (d *DB) FindingMetaByNodeID(taskID int64) (map[int64]FindingMeta, error) {
	out := map[int64]FindingMeta{}
	if taskID <= 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT node_id, id, COALESCE(status,'pending'), COALESCE(remark,''), COALESCE(evidence,''), asset_ids, COALESCE(intake_status,'unevaluated'), (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=findings.id) FROM findings
		WHERE task_id=$1 AND node_id IS NOT NULL`, taskID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var nid int64
		var m FindingMeta
		var aidsJSON string
		if err := rows.Scan(&nid, &m.ID, &m.Status, &m.Remark, &m.Evidence, &aidsJSON, &m.IntakeStatus, &m.TrafficCount); err != nil {
			return out, err
		}
		_ = json.Unmarshal([]byte(aidsJSON), &m.AssetIDs)
		out[nid] = m
	}
	return out, rows.Err()
}
