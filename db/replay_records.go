package db

// 请求重发的留档记录（回放留档）。
//
// 每次带归属任务的发送留一条：请求（方法/地址/头/正文）、响应（状态/头/正文）、耗时与错误。
// 凭据在入库前已由调用方脱敏，这里原样存取。表 replay_records 的列照 zym200422/ARTEX 原样建，
// 两边可以 pg_dump --table 互导，所以读写都按列名逐个写、不依赖列序。

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var (
	ErrReplayNotFound         = errors.New("replay record not found")
	ErrReplayDeleteScopeEmpty = errors.New("replay delete scope is empty")
)

// ReplayIDRange 是重放编号过滤：From/To 同时为 0 表示不过滤；
// 只给 From = 单条编号；From+To = 闭区间（例如 12-19）。
type ReplayIDRange struct {
	From int64
	To   int64
}

// Active 报告该范围是否生效。
func (r ReplayIDRange) Active() bool { return r.From > 0 || r.To > 0 }

// ParseReplayIDRange 解析前端传入的编号过滤："12" / "12-19" / "" 三种形态。
func ParseReplayIDRange(raw string) (ReplayIDRange, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return ReplayIDRange{}, nil
	}
	if idx := strings.Index(value, "-"); idx >= 0 {
		from, err1 := strconv.ParseInt(strings.TrimSpace(value[:idx]), 10, 64)
		to, err2 := strconv.ParseInt(strings.TrimSpace(value[idx+1:]), 10, 64)
		if err1 != nil || err2 != nil || from <= 0 || to <= 0 {
			return ReplayIDRange{}, fmt.Errorf("编号范围格式应为 12-19")
		}
		if from > to {
			from, to = to, from
		}
		return ReplayIDRange{From: from, To: to}, nil
	}
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id <= 0 {
		return ReplayIDRange{}, fmt.Errorf("重放编号应为正整数，或 12-19 这样的区间")
	}
	return ReplayIDRange{From: id, To: id}, nil
}

// ReplayRecord 是一次发送的完整留档。
type ReplayRecord struct {
	ID                int64             `json:"id"`
	TaskID            string            `json:"task_id,omitempty"`
	Format            string            `json:"format"` // burp|curl|repeater（请求来源）
	Scheme            string            `json:"scheme"` // http|https
	Method            string            `json:"method"`
	URL               string            `json:"url"`
	ReqHeaders        map[string]string `json:"req_headers"`
	ReqBody           string            `json:"req_body"`
	Status            int               `json:"status"`
	StatusText        string            `json:"status_text"`
	RespHeaders       map[string]string `json:"resp_headers"`
	RespBody          string            `json:"resp_body"`
	RespBodyTruncated bool              `json:"resp_body_truncated"`
	DurationMs        int64             `json:"duration_ms"`
	RespLen           int64             `json:"resp_len"`
	Error             string            `json:"error,omitempty"`
	CreatedAt         time.Time         `json:"created_at"`
	// 以下三列是我方加的。
	Redacted bool   `json:"redacted"`
	Proto    string `json:"proto"`
	FinalURL string `json:"final_url"`
}

const replayCols = `id, task_id, format, scheme, method, url, req_headers, req_body,
       status, status_text, resp_headers, resp_body, resp_body_truncated,
       duration_ms, resp_len, error, created_at, redacted, proto, final_url`

func scanReplay(row interface{ Scan(...any) error }) (ReplayRecord, error) {
	var (
		rec      ReplayRecord
		reqHdrs  []byte
		respHdrs []byte
	)
	err := row.Scan(
		&rec.ID, &rec.TaskID, &rec.Format, &rec.Scheme, &rec.Method, &rec.URL, &reqHdrs, &rec.ReqBody,
		&rec.Status, &rec.StatusText, &respHdrs, &rec.RespBody, &rec.RespBodyTruncated,
		&rec.DurationMs, &rec.RespLen, &rec.Error, &rec.CreatedAt,
		&rec.Redacted, &rec.Proto, &rec.FinalURL,
	)
	if err != nil {
		return rec, err
	}
	rec.ReqHeaders = map[string]string{}
	rec.RespHeaders = map[string]string{}
	_ = json.Unmarshal(reqHdrs, &rec.ReqHeaders)
	_ = json.Unmarshal(respHdrs, &rec.RespHeaders)
	return rec, nil
}

// replayWhere 按任务与编号范围拼 WHERE 子句；taskID 为空表示不限任务。
// 编号只进参数，不拼进 SQL。
func replayWhere(taskID string, ids ReplayIDRange) (string, []any) {
	where := make([]string, 0, 3)
	args := make([]any, 0, 3)
	if taskID != "" {
		args = append(args, taskID)
		where = append(where, fmt.Sprintf("task_id=$%d", len(args)))
	}
	if ids.From > 0 {
		args = append(args, ids.From)
		where = append(where, fmt.Sprintf("id >= $%d", len(args)))
	}
	if ids.To > 0 {
		args = append(args, ids.To)
		where = append(where, fmt.Sprintf("id <= $%d", len(args)))
	}
	if len(where) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(where, " AND "), args
}

// CreateReplay 保存一条留档，返回带自增编号与创建时间的记录。
func (d *DB) CreateReplay(ctx context.Context, rec ReplayRecord) (ReplayRecord, error) {
	if rec.ReqHeaders == nil {
		rec.ReqHeaders = map[string]string{}
	}
	if rec.RespHeaders == nil {
		rec.RespHeaders = map[string]string{}
	}
	reqHdrs, err := json.Marshal(rec.ReqHeaders)
	if err != nil {
		return rec, err
	}
	respHdrs, err := json.Marshal(rec.RespHeaders)
	if err != nil {
		return rec, err
	}
	row := d.QueryRowContext(ctx, `INSERT INTO replay_records(
			task_id, format, scheme, method, url, req_headers, req_body,
			status, status_text, resp_headers, resp_body, resp_body_truncated,
			duration_ms, resp_len, error, redacted, proto, final_url)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
		RETURNING `+replayCols,
		rec.TaskID, rec.Format, rec.Scheme, rec.Method, rec.URL, reqHdrs, rec.ReqBody,
		rec.Status, rec.StatusText, respHdrs, rec.RespBody, rec.RespBodyTruncated,
		rec.DurationMs, rec.RespLen, rec.Error, rec.Redacted, rec.Proto, rec.FinalURL,
	)
	return scanReplay(row)
}

// ListReplays 按任务过滤（空 = 不限）倒序分页，返回本页记录与总数。
func (d *DB) ListReplays(ctx context.Context, taskID string, limit, offset int, ids ReplayIDRange) ([]ReplayRecord, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	clause, args := replayWhere(taskID, ids)

	var total int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM replay_records`+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append(append([]any{}, args...), limit, offset)
	rows, err := d.QueryContext(ctx, `SELECT `+replayCols+` FROM replay_records`+clause+
		fmt.Sprintf(` ORDER BY id DESC LIMIT $%d OFFSET $%d`, len(args)+1, len(args)+2), pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]ReplayRecord, 0, limit)
	for rows.Next() {
		rec, sErr := scanReplay(rows)
		if sErr != nil {
			return nil, 0, sErr
		}
		out = append(out, rec)
	}
	return out, total, rows.Err()
}

// GetReplay 取单条记录；不存在时报 ErrReplayNotFound。
func (d *DB) GetReplay(ctx context.Context, id int64) (ReplayRecord, error) {
	rec, err := scanReplay(d.QueryRowContext(ctx, `SELECT `+replayCols+` FROM replay_records WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return rec, ErrReplayNotFound
	}
	return rec, err
}

// DeleteReplay 物理删除一条记录；不存在时报 ErrReplayNotFound。
func (d *DB) DeleteReplay(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM replay_records WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrReplayNotFound
	}
	return nil
}

// DeleteReplays 批量删除，范围取三者的交集筛选（给出的条件逐条都要满足）：
//
//	taskID   非空  → 只删这个任务的
//	ids      非空  → 只删这些编号
//	idRange  生效  → 只删这个编号区间（闭区间）
//
// 三者都空等于清空全部，直接拒绝（ErrReplayDeleteScopeEmpty）：这个口子只能由「清空某个任务」
// 或「删选中的这些」明确打开。返回实际删除行数。
func (d *DB) DeleteReplays(ctx context.Context, taskID string, ids []int64, idRange ReplayIDRange) (int64, error) {
	if taskID == "" && len(ids) == 0 && !idRange.Active() {
		return 0, ErrReplayDeleteScopeEmpty
	}
	clause, args := replayWhere(taskID, idRange)
	if len(ids) > 0 {
		args = append(args, ids)
		cond := fmt.Sprintf("id = ANY($%d::bigint[])", len(args))
		if clause == "" {
			clause = " WHERE " + cond
		} else {
			clause += " AND " + cond
		}
	}
	res, err := d.ExecContext(ctx, `DELETE FROM replay_records`+clause, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
