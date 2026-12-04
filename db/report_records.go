package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/redact"
)

// 交付报告的两张表（内容与渲染在 report 包）：
//   - finding_delivery_overrides：一个漏洞五段内容的人工覆盖；内容在入库前脱敏。
//   - report_records：生成过的交付报告，冻结成快照入库——换台电脑也能下载，谁在什么时候
//     选了哪些漏洞也查得到。不挂任务也能存；任务删了记录还在（审计），所以不设外键。

var (
	ErrReportNotFound = errors.New("报告记录不存在")
	ErrReportInvalid  = errors.New("报告记录内容不合法")
)

const (
	deliveryOverrideMax = 32 << 10 // 每一段的上限
	reportTitleMax      = 300
	reportSnapshotMax   = 16 << 20
	reportListMax       = 200
)

type FindingDeliveryOverride struct {
	FindingID    int64     `json:"finding_id"`
	Title        string    `json:"title"`
	Hazard       string    `json:"hazard"`
	Description  string    `json:"description"`
	Reproduction string    `json:"reproduction"`
	Remediation  string    `json:"remediation"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// GetFindingDeliveryOverride 读一个漏洞的人工覆盖；没有记录时返回 (nil, nil)。
func (d *DB) GetFindingDeliveryOverride(ctx context.Context, findingID int64) (*FindingDeliveryOverride, error) {
	out := &FindingDeliveryOverride{FindingID: findingID}
	err := d.QueryRowContext(ctx, `SELECT title,hazard,description,reproduction,remediation,updated_at FROM finding_delivery_overrides WHERE finding_id=$1`, findingID).
		Scan(&out.Title, &out.Hazard, &out.Description, &out.Reproduction, &out.Remediation, &out.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SetFindingDeliveryOverride 整体替换一个漏洞的人工覆盖；五段全空就是删除。内容脱敏后入库。
func (d *DB) SetFindingDeliveryOverride(ctx context.Context, findingID int64, in FindingDeliveryOverride) error {
	in = normalizeDeliveryOverride(in)
	if in.empty() {
		_, err := d.ExecContext(ctx, `DELETE FROM finding_delivery_overrides WHERE finding_id=$1`, findingID)
		return err
	}
	for name, value := range map[string]string{"标题": in.Title, "危害": in.Hazard, "描述": in.Description, "复现": in.Reproduction, "修复建议": in.Remediation} {
		if len(value) > deliveryOverrideMax {
			return fmt.Errorf("%w：交付内容「%s」超过 %d 字节", ErrReportInvalid, name, deliveryOverrideMax)
		}
	}
	var exists bool
	if err := d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1)`, findingID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrFindingNotFound
	}
	_, err := d.ExecContext(ctx, `INSERT INTO finding_delivery_overrides(finding_id,title,hazard,description,reproduction,remediation,updated_at)
VALUES($1,$2,$3,$4,$5,$6,now())
ON CONFLICT(finding_id) DO UPDATE SET title=EXCLUDED.title,hazard=EXCLUDED.hazard,description=EXCLUDED.description,reproduction=EXCLUDED.reproduction,remediation=EXCLUDED.remediation,updated_at=now()`,
		findingID, in.Title, in.Hazard, in.Description, in.Reproduction, in.Remediation)
	return err
}

func (in FindingDeliveryOverride) empty() bool {
	return in.Title == "" && in.Hazard == "" && in.Description == "" && in.Reproduction == "" && in.Remediation == ""
}

// normalizeDeliveryOverride 去空白、清掉 PostgreSQL text 列不收的字符，并把凭据换掉：
// 地址里的凭据参数、请求报文 / curl 命令里的凭据头与凭据字段。
func normalizeDeliveryOverride(in FindingDeliveryOverride) FindingDeliveryOverride {
	for _, field := range []*string{&in.Title, &in.Hazard, &in.Description, &in.Reproduction, &in.Remediation} {
		text := strings.TrimSpace(utf8Clean(*field))
		if text != "" {
			text, _ = redact.Markdown(text)
		}
		*field = text
	}
	return in
}

// ListFindingDeliveryOverrides 批量读人工覆盖，按漏洞编号取。
func (d *DB) ListFindingDeliveryOverrides(ctx context.Context, ids []int64) (map[int64]FindingDeliveryOverride, error) {
	out := map[int64]FindingDeliveryOverride{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT finding_id,title,hazard,description,reproduction,remediation,updated_at FROM finding_delivery_overrides WHERE finding_id=ANY($1::bigint[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var o FindingDeliveryOverride
		if err := rows.Scan(&o.FindingID, &o.Title, &o.Hazard, &o.Description, &o.Reproduction, &o.Remediation, &o.UpdatedAt); err != nil {
			return nil, err
		}
		out[o.FindingID] = o
	}
	return out, rows.Err()
}

type ReportRecord struct {
	ID                               int64
	TaskID                           *int64
	Title, Client, CreatedBy         string
	FindingIDs                       []int64
	IncludeDetailed, IncludeOverview bool
	Incomplete                       int
	Stats                            map[string]int
	Snapshot                         json.RawMessage // report.DeliveryDoc 的 JSON；列表接口不带
	CreatedAt                        time.Time
}

// CreateReportRecord 存一份生成好的交付报告。db 层只验形状：标题、快照是合法 JSON 且不超限、漏洞编号为正数。
func (d *DB) CreateReportRecord(ctx context.Context, in ReportRecord) (ReportRecord, error) {
	in.Title = strings.TrimSpace(utf8Clean(in.Title))
	if in.Stats == nil {
		in.Stats = map[string]int{}
	}
	stats, _ := json.Marshal(in.Stats)
	bad := func(reason string) (ReportRecord, error) {
		return ReportRecord{}, fmt.Errorf("%w：%s", ErrReportInvalid, reason)
	}
	switch {
	case in.Title == "":
		return bad("标题不能为空")
	case len(in.Title) > reportTitleMax:
		return bad("标题过长")
	case len(in.Snapshot) == 0 || !json.Valid(in.Snapshot):
		return bad("快照不是合法 JSON")
	case len(in.Snapshot) > reportSnapshotMax:
		return bad("快照过大")
	}
	if in.FindingIDs == nil {
		in.FindingIDs = []int64{}
	}
	for _, id := range in.FindingIDs {
		if id <= 0 {
			return bad("漏洞编号必须为正数")
		}
	}
	out := in
	var taskID any
	if in.TaskID != nil {
		taskID = *in.TaskID
	}
	err := d.QueryRowContext(ctx, `INSERT INTO report_records(task_id,title,client,created_by,finding_ids,include_detailed,include_overview,incomplete,stats,snapshot)
VALUES($1,$2,$3,$4,$5::bigint[],$6,$7,$8,$9::jsonb,$10::jsonb) RETURNING id,created_at`, taskID, in.Title, utf8Clean(in.Client), utf8Clean(in.CreatedBy), in.FindingIDs,
		in.IncludeDetailed, in.IncludeOverview, in.Incomplete, string(stats), string(in.Snapshot)).Scan(&out.ID, &out.CreatedAt)
	return out, err
}

// ListReportRecords 列报告记录，新的在前；不带快照。taskID 为 nil 时列全部。
func (d *DB) ListReportRecords(ctx context.Context, taskID *int64, limit, offset int) ([]ReportRecord, int, error) {
	if limit <= 0 || limit > reportListMax {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM report_records WHERE ($1::bigint IS NULL OR task_id=$1)`, taskID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := d.QueryContext(ctx, `SELECT id,task_id,title,client,created_by,finding_ids,include_detailed,include_overview,incomplete,stats,created_at
FROM report_records WHERE ($1::bigint IS NULL OR task_id=$1) ORDER BY id DESC LIMIT $2 OFFSET $3`, taskID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	list := []ReportRecord{}
	for rows.Next() {
		var r ReportRecord
		var rawIDs, rawStats []byte
		var taskID sql.NullInt64
		if err := rows.Scan(&r.ID, &taskID, &r.Title, &r.Client, &r.CreatedBy, &rawIDs, &r.IncludeDetailed, &r.IncludeOverview, &r.Incomplete, &rawStats, &r.CreatedAt); err != nil {
			return nil, 0, err
		}
		r.TaskID = nullableInt64(taskID)
		r.FindingIDs = parseBigIntArray(rawIDs)
		if err := json.Unmarshal(rawStats, &r.Stats); err != nil {
			return nil, 0, err
		}
		list = append(list, r)
	}
	return list, total, rows.Err()
}

// GetReportRecord 读一条报告记录（带快照）。
func (d *DB) GetReportRecord(ctx context.Context, id int64) (*ReportRecord, error) {
	var r ReportRecord
	var rawIDs, rawStats []byte
	var taskID sql.NullInt64
	err := d.QueryRowContext(ctx, `SELECT id,task_id,title,client,created_by,finding_ids,include_detailed,include_overview,incomplete,stats,snapshot,created_at
FROM report_records WHERE id=$1`, id).Scan(&r.ID, &taskID, &r.Title, &r.Client, &r.CreatedBy, &rawIDs, &r.IncludeDetailed, &r.IncludeOverview, &r.Incomplete, &rawStats, &r.Snapshot, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrReportNotFound
	}
	if err != nil {
		return nil, err
	}
	r.TaskID = nullableInt64(taskID)
	r.FindingIDs = parseBigIntArray(rawIDs)
	if err := json.Unmarshal(rawStats, &r.Stats); err != nil {
		return nil, err
	}
	return &r, nil
}

// DeleteReportRecord 删一条报告记录；不存在时报 ErrReportNotFound。
func (d *DB) DeleteReportRecord(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM report_records WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrReportNotFound
	}
	return err
}

func nullableInt64(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	value := v.Int64
	return &value
}

// parseBigIntArray 解 PostgreSQL 数组的文本形态（`{7,9}`，空数组是 `{}`）。
func parseBigIntArray(raw []byte) []int64 {
	out := []int64{}
	text := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(string(raw)), "{"), "}")
	for _, part := range strings.Split(text, ",") {
		if v, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(part), `"`), 10, 64); err == nil {
			out = append(out, v)
		}
	}
	return out
}
