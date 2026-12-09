package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/redact"
)

// 漏洞的结构化复现：入口、前置条件、逐步「做什么 / 看到什么 / 证明什么」。
//
// 它是漏洞的附属结构，不是报告正文：改它不动 evidence_version，也不会让已生成的报告标记待更新。
// 每一步可以挂真实流量（该漏洞已绑定的快照）或请求重发留档（同一任务），让人能点回原始报文。
// 写入只有两个入口——report_finding 顺带带上（agent），与 SetFindingReproduction（agent 工具 / 人工接口）；
// 两条路都先过 NormalizeFindingReproduction（形态校验 + 凭据脱敏），再在事务里校验引用。

const (
	ReproductionSourceAgent  = "agent"  // Agent 写的
	ReproductionSourceManual = "manual" // 人工写的；之后 Agent 不能覆盖

	ReproductionStatusSaved   = "saved"   // report_finding 的返回：复现已保存
	ReproductionStatusSkipped = "skipped" // report_finding 的返回：复现有问题、没存，漏洞照常登记

	reproductionMaxSteps         = 50
	reproductionMaxPrerequisites = 50
	reproductionMaxMessage       = 64 << 10 // 单条请求 / 响应原文
	reproductionMaxNote          = 2000     // 证明点 / 预期 / 单条前置条件
	reproductionMaxEntry         = 2000
)

var ErrReproductionManual = errors.New("复现步骤已被人工编辑，Agent 不能覆盖")

type ReproductionStep struct {
	TrafficID string `json:"traffic_id,omitempty"` // 该漏洞已绑定流量的原始 ID（快照的 source_traffic_id）
	ReplayID  int64  `json:"replay_id,omitempty"`  // 同一任务的请求重发留档编号
	Request   string `json:"request,omitempty"`
	Response  string `json:"response,omitempty"`
	Expected  string `json:"expected,omitempty"`
	Proves    string `json:"proves"`
	// 下面两项只有读接口带，页面不用再逐条去查。引用还在但带不出摘要，说明流量已解绑或留档已删除。
	Traffic *ReproductionTraffic `json:"traffic,omitempty"`
	Replay  *ReproductionReplay  `json:"replay,omitempty"`
}

type ReproductionTraffic struct {
	BindingID       int64  `json:"binding_id,string"`
	SourceTrafficID string `json:"source_traffic_id"`
	Role            string `json:"role"`
	Method          string `json:"method"`
	URL             string `json:"url"`
	Status          int    `json:"status"`
}

type ReproductionReplay struct {
	ID     int64  `json:"id"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Status int    `json:"status"`
}

type FindingReproduction struct {
	FindingID     int64              `json:"finding_id,string,omitempty"`
	EntryPoint    string             `json:"entry_point,omitempty"`
	Prerequisites []string           `json:"prerequisites"`
	Steps         []ReproductionStep `json:"steps"`
	Source        string             `json:"source,omitempty"`
	UpdatedAt     time.Time          `json:"updated_at,omitempty"`
}

// NormalizeFindingReproduction 校验形态并把凭据换掉（就地修改）。不查库：引用是否有效在事务里验。
func NormalizeFindingReproduction(in *FindingReproduction) error {
	if len(in.Steps) == 0 {
		return InputErr("复现至少要有一步")
	}
	if len(in.Steps) > reproductionMaxSteps {
		return InputErr("复现最多 %d 步", reproductionMaxSteps)
	}
	in.EntryPoint = strings.TrimSpace(utf8Clean(in.EntryPoint))
	if len(in.EntryPoint) > reproductionMaxEntry {
		return InputErr("入口点不能超过 %d 字节", reproductionMaxEntry)
	}
	in.EntryPoint, _ = redact.URLTokens(in.EntryPoint)

	prerequisites := make([]string, 0, len(in.Prerequisites))
	for _, item := range in.Prerequisites {
		item = strings.TrimSpace(utf8Clean(item))
		if item == "" {
			continue
		}
		if len(item) > reproductionMaxNote {
			return InputErr("单条前置条件不能超过 %d 字节", reproductionMaxNote)
		}
		prerequisites = append(prerequisites, item)
	}
	if len(prerequisites) > reproductionMaxPrerequisites {
		return InputErr("前置条件最多 %d 条", reproductionMaxPrerequisites)
	}
	in.Prerequisites = prerequisites

	for i := range in.Steps {
		step := &in.Steps[i]
		if step.TrafficID != "" && strings.TrimSpace(utf8Clean(step.TrafficID)) == "" {
			return InputErr("第 %d 步的 traffic_id 为空", i+1)
		}
		step.TrafficID = strings.TrimSpace(utf8Clean(step.TrafficID))
		if step.ReplayID < 0 {
			return InputErr("第 %d 步的 replay_id 无效", i+1)
		}
		step.Proves = strings.TrimSpace(utf8Clean(step.Proves))
		if step.Proves == "" {
			return InputErr("第 %d 步缺少 proves（这一步证明了什么）", i+1)
		}
		if len(step.Proves) > reproductionMaxNote {
			return InputErr("第 %d 步的 proves 不能超过 %d 字节", i+1, reproductionMaxNote)
		}
		step.Expected = strings.TrimSpace(utf8Clean(step.Expected))
		if len(step.Expected) > reproductionMaxNote {
			return InputErr("第 %d 步的 expected 不能超过 %d 字节", i+1, reproductionMaxNote)
		}
		for _, field := range []*string{&step.Request, &step.Response} {
			*field = utf8Clean(*field)
			if len(*field) > reproductionMaxMessage {
				return InputErr("第 %d 步的请求 / 响应原文不能超过 %d 字节；过长的请只留关键报文，完整内容用 traffic_id 引用已绑定流量", i+1, reproductionMaxMessage)
			}
			*field, _ = redact.HTTPMessage(*field)
		}
		// 读接口才带的摘要不落库。
		step.Traffic, step.Replay = nil, nil
	}
	return nil
}

// txSavepoint 把 fn 里的失败隔离在保存点里：fn 出错时只撤销 fn 做过的写入，外层事务照常提交。
func txSavepoint(ctx context.Context, tx *sql.Tx, name string, fn func() error) error {
	if _, err := tx.ExecContext(ctx, `SAVEPOINT `+name); err != nil {
		return err
	}
	if err := fn(); err != nil {
		_, _ = tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT `+name)
		return err
	}
	_, err := tx.ExecContext(ctx, `RELEASE SAVEPOINT `+name)
	return err
}

// saveFindingReproductionTx 校验引用并整体替换一个漏洞的复现结构。调用方负责证据锁。
func saveFindingReproductionTx(ctx context.Context, tx *sql.Tx, findingID int64, in FindingReproduction, source string) error {
	if source != ReproductionSourceAgent && source != ReproductionSourceManual {
		return InputErr("复现来源 %q 无效", source)
	}
	if err := NormalizeFindingReproduction(&in); err != nil {
		return err
	}
	var taskID sql.NullInt64
	if err := tx.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	var previous string
	err := tx.QueryRow(`SELECT source FROM finding_reproductions WHERE finding_id=$1`, findingID).Scan(&previous)
	switch {
	case err == nil:
		if previous == ReproductionSourceManual && source == ReproductionSourceAgent {
			return ErrReproductionManual
		}
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	if err := checkReproductionRefsTx(tx, findingID, taskID, in.Steps); err != nil {
		return err
	}
	prerequisites, _ := json.Marshal(in.Prerequisites)
	steps, err := json.Marshal(in.Steps)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO finding_reproductions(finding_id,entry_point,prerequisites,steps,source,updated_at)
VALUES($1,$2,$3,$4,$5,now())
ON CONFLICT(finding_id) DO UPDATE SET entry_point=EXCLUDED.entry_point,prerequisites=EXCLUDED.prerequisites,steps=EXCLUDED.steps,source=EXCLUDED.source,updated_at=now()`,
		findingID, in.EntryPoint, prerequisites, steps, source)
	return err
}

// checkReproductionRefsTx：traffic_id 必须是该漏洞已绑定流量的原始 ID，replay_id 必须是同一任务的留档。
func checkReproductionRefsTx(tx *sql.Tx, findingID int64, taskID sql.NullInt64, steps []ReproductionStep) error {
	trafficIDs, replayIDs := map[string]bool{}, []int64{}
	for _, step := range steps {
		if step.TrafficID != "" {
			trafficIDs[step.TrafficID] = true
		}
		if step.ReplayID > 0 && !containsInt64(replayIDs, step.ReplayID) {
			replayIDs = append(replayIDs, step.ReplayID)
		}
	}
	if len(trafficIDs) > 0 {
		rows, err := tx.Query(`SELECT s.source_traffic_id FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1`, findingID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			delete(trafficIDs, id)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for id := range trafficIDs {
			return InputErr("复现步骤引用的流量 %s 未绑定到本漏洞（先绑定流量，或去掉该 traffic_id）", id)
		}
	}
	if len(replayIDs) > 0 {
		if !taskID.Valid {
			return InputErr("复现步骤引用了请求重发留档，但该漏洞不属于任何任务")
		}
		rows, err := tx.Query(`SELECT id FROM replay_records WHERE task_id=$1 AND id=ANY($2::bigint[])`, strconv.FormatInt(taskID.Int64, 10), replayIDs)
		if err != nil {
			return err
		}
		found := map[int64]bool{}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			found[id] = true
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, id := range replayIDs {
			if !found[id] {
				return InputErr("复现步骤引用的留档 #%d 不属于本任务或已删除", id)
			}
		}
	}
	return nil
}

func containsInt64(list []int64, value int64) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// findingReproductionTx 读一条复现并补上引用的摘要；没有则返回 nil。
func findingReproductionTx(tx *sql.Tx, findingID int64) (*FindingReproduction, error) {
	out := &FindingReproduction{FindingID: findingID, Prerequisites: []string{}, Steps: []ReproductionStep{}}
	var prerequisites, steps []byte
	err := tx.QueryRow(`SELECT entry_point,prerequisites,steps,source,updated_at FROM finding_reproductions WHERE finding_id=$1`, findingID).
		Scan(&out.EntryPoint, &prerequisites, &steps, &out.Source, &out.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(prerequisites, &out.Prerequisites); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(steps, &out.Steps); err != nil {
		return nil, err
	}
	out.Prerequisites = nonNilStrings(out.Prerequisites)
	if out.Steps == nil {
		out.Steps = []ReproductionStep{}
	}

	wantTraffic, replayIDs := map[string]bool{}, []int64{}
	for _, step := range out.Steps {
		if step.TrafficID != "" {
			wantTraffic[step.TrafficID] = true
		}
		if step.ReplayID > 0 && !containsInt64(replayIDs, step.ReplayID) {
			replayIDs = append(replayIDs, step.ReplayID)
		}
	}
	if len(wantTraffic) > 0 {
		rows, err := tx.Query(`SELECT b.id,b.role,s.source_traffic_id,s.method,s.url,s.status
FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1 ORDER BY b.position,b.id`, findingID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var ref ReproductionTraffic
			if err := rows.Scan(&ref.BindingID, &ref.Role, &ref.SourceTrafficID, &ref.Method, &ref.URL, &ref.Status); err != nil {
				return nil, err
			}
			for i := range out.Steps {
				if out.Steps[i].TrafficID == ref.SourceTrafficID && out.Steps[i].Traffic == nil {
					out.Steps[i].Traffic = &ref
				}
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if len(replayIDs) > 0 {
		rows, err := tx.Query(`SELECT id,method,url,status FROM replay_records WHERE id=ANY($1::bigint[])`, replayIDs)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var ref ReproductionReplay
			if err := rows.Scan(&ref.ID, &ref.Method, &ref.URL, &ref.Status); err != nil {
				return nil, err
			}
			for i := range out.Steps {
				if out.Steps[i].ReplayID == ref.ID && out.Steps[i].Replay == nil {
					out.Steps[i].Replay = &ref
				}
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func nonNilStrings(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

func reproductionFindingExistsTx(tx *sql.Tx, findingID int64) error {
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1)`, findingID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrFindingNotFound
	}
	return nil
}

// GetFindingReproduction 读一个漏洞的复现结构；没有记录时返回 (nil, nil)，漏洞不存在返回 ErrFindingNotFound。
func (d *DB) GetFindingReproduction(ctx context.Context, findingID int64) (out *FindingReproduction, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := reproductionFindingExistsTx(tx, findingID); err != nil {
			return err
		}
		out, err = findingReproductionTx(tx, findingID)
		return err
	})
	return
}

// SetFindingReproduction 整体替换一个漏洞的复现结构。引用不合法时整体拒绝，不留半份。
// 已有人工版本时，agent 来源的写入返回 ErrReproductionManual。
func (d *DB) SetFindingReproduction(ctx context.Context, findingID int64, in FindingReproduction, source string) (*FindingReproduction, error) {
	if err := NormalizeFindingReproduction(&in); err != nil {
		return nil, err
	}
	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		return saveFindingReproductionTx(ctx, tx, findingID, in, source)
	})
	if err != nil {
		return nil, err
	}
	return d.GetFindingReproduction(ctx, findingID)
}

// DeleteFindingReproduction 删掉一个漏洞的复现结构；本来就没有时不算错。
func (d *DB) DeleteFindingReproduction(ctx context.Context, findingID int64) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM finding_reproductions WHERE finding_id=$1`, findingID)
		return err
	})
}
