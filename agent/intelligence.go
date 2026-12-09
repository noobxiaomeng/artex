package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Missing host/setting means off. Rechecked on every write for running sessions.
var IntelligenceEnabled func() bool
var IntelligenceRecord func(context.Context, int64, int64, string, db.IntelligenceInput) (int64, error)
var CredentialRecorded func()

// IntelligenceQuery is the host-injected read path for get_credential /
// list_intelligence. nil = the read tools report "unavailable".
// Wired by server.assembly to pg.ListIntelligence so workers can consume
// verified credentials mid-run (凭据消费链).
var IntelligenceQuery func(ctx context.Context, f db.IntelligenceFilter) (*db.IntelligencePage, error)

func intelligenceEnabled() bool { return IntelligenceEnabled != nil && IntelligenceEnabled() }

// IntelligenceBusinessError 是「可以原样告诉模型」的业务失败（开关关闭、缺任务上下文、
// 参数不合法）：它的文案是写给人看的口径，不含库的实现细节。库/驱动的失败一律不进它。
type IntelligenceBusinessError struct{ Msg string }

func (e IntelligenceBusinessError) Error() string { return e.Msg }

// intelligenceStoreErrorText 把库/驱动的失败翻成给模型看的固定文案：原始错误里有表名、
// 约束名、SQLSTATE 与连接身份，会随对话进 transcript 与 activity.detail 落库（与
// agent/impact.go 的收束同口径：原始错误只进日志）。可识别的业务错误
// （db.ErrIntelligenceInvalid / ErrIntelligenceNotFound / IntelligenceBusinessError）
// 原样回显，模型才知道该改什么。
func intelligenceStoreErrorText(action string, err error) string {
	var business IntelligenceBusinessError
	if errors.Is(err, db.ErrIntelligenceInvalid) || errors.Is(err, db.ErrIntelligenceNotFound) ||
		errors.As(err, &business) {
		return err.Error()
	}
	log.Printf("[intelligence] %s失败: %v", action, err)
	return "情报" + action + "失败，请稍后重试"
}

func intelligenceSchema() map[string]any {
	return obj(map[string]any{
		"kind":       map[string]any{"type": "string", "enum": []string{"credential", "lead", "sensitive_data"}},
		"title":      str("简短标题，禁止包含密码、Token 或敏感数据原文"),
		"content":    str("实际获取的信息。凭据用 JSON 字符串保存账号/密码/Token 等；敏感数据仅少量样例、数量和文件位置，禁止整库粘贴"),
		"evidence":   str("真实来源：命令/请求/响应/文件位置及关键观察，禁止编造"),
		"confidence": map[string]any{"type": "string", "enum": []string{"observed", "inferred"}},
		"status":     str("凭据 unverified/verified/invalid；线索 pending/in_progress/dismissed/converted；敏感数据 suspected/confirmed/dismissed。省略时保守默认，verified 需要真实认证成功证据"),
		"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
	}, "kind", "title", "content", "evidence", "confidence")
}
func (t *ToolSet) saveIntelligence(ctx context.Context, nodeID int64, in db.IntelligenceInput) (int64, error) {
	if !intelligenceEnabled() || IntelligenceRecord == nil {
		return 0, IntelligenceBusinessError{Msg: "任务情报自动记录已关闭"}
	}
	taskID := t.taskID
	if taskID <= 0 {
		taskID = RunInfoFrom(ctx).TaskID
	}
	if taskID <= 0 {
		return 0, IntelligenceBusinessError{Msg: "任务情报需要当前任务上下文"}
	}
	if nodeID <= 0 {
		nodeID = t.ownerNode
	}
	if nodeID <= 0 {
		nodeID = RunInfoFrom(ctx).IntentID
	}
	id, err := IntelligenceRecord(ctx, taskID, nodeID, t.worker, in)
	if err == nil {
		t.noteWrite(func(w *WriteCounts) { w.Intelligence++ })
	}
	return id, err
}
func (t *ToolSet) recordIntelligence() actool.CoreTool {
	return writeTool("record_intelligence", "记录当前任务实际获取的凭据、重要线索或敏感数据。任务和执行来源由系统绑定；凭据发现不等于验证成功。重复记录会去重。", intelligenceSchema(), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var in db.IntelligenceInput
		if err := json.Unmarshal(raw, &in); err != nil {
			return actool.Errorf("无效情报参数"), nil
		}
		id, err := t.saveIntelligence(ctx, 0, in)
		if err != nil {
			return actool.Errorf(intelligenceStoreErrorText("写入", err)), nil
		}
		return actool.Text(fmt.Sprintf("intelligence recorded: %d", id)), nil
	})
}

// getCredential returns verified credentials for this task, newest first.
// kind filter: "credential" (default) | "lead" | "sensitive_data". Workers use
// this to pick up A/B test accounts mid-run instead of re-harvesting from scratch.
func (t *ToolSet) getCredential() actool.CoreTool {
	return readTool("get_credential", "查询本任务已记录的情报（默认只看凭据）。返回 id/kind/title/status/content/confidence/asset_ids——content 是 JSON 字符串（账号/密码/Token/Cookie）。只回读本任务及其直接关联任务；inherited=true 表示来自关联任务。优先用 status=verified 的条目做认证测试；unverified 需要自行验证后再用。", obj(map[string]any{
		"kind":   map[string]any{"type": "string", "enum": []string{"credential", "lead", "sensitive_data"}, "description": "过滤情报类型，默认 credential"},
		"status": map[string]any{"type": "string", "description": "过滤状态，如 verified/unverified/invalid"},
		"limit":  idp("返回条数，默认 10，最大 50"),
	}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		if IntelligenceQuery == nil {
			return actool.Errorf("get_credential 未接线：host 未注入 IntelligenceQuery"), nil
		}
		taskID := t.taskID
		if taskID <= 0 {
			taskID = RunInfoFrom(ctx).TaskID
		}
		if taskID <= 0 {
			return actool.Errorf("get_credential 需要任务上下文"), nil
		}
		var f struct {
			Kind   string `json:"kind"`
			Status string `json:"status"`
			Limit  int    `json:"limit"`
		}
		_ = json.Unmarshal(raw, &f)
		if f.Kind == "" {
			f.Kind = "credential"
		}
		if f.Limit <= 0 || f.Limit > 50 {
			f.Limit = 10
		}
		page, err := IntelligenceQuery(ctx, db.IntelligenceFilter{
			TaskID: taskID,
			Kind:   f.Kind,
			Status: f.Status,
			Limit:  f.Limit,
		})
		if err != nil {
			return actool.Errorf(intelligenceStoreErrorText("查询", err)), nil
		}
		out := make([]map[string]any, 0, len(page.Items))
		for _, item := range page.Items {
			m := map[string]any{
				"id":         item.ID,
				"kind":       item.Kind,
				"title":      item.Title,
				"status":     item.Status,
				"content":    item.Content,
				"confidence": item.Confidence,
				"asset_ids":  item.AssetIDs,
			}
			if item.Inherited {
				m["inherited"] = true
				m["source_task_id"] = item.TaskID
			}
			out = append(out, m)
		}
		return jsonResult(map[string]any{
			"items":  out,
			"total":  page.Total,
			"counts": page.Counts,
		})
	})
}
func intelligenceWorkflow(ctx context.Context, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	enabled := intelligenceEnabled() && RunInfoFrom(ctx).TaskID > 0
	out := make([]actool.CoreTool, 0, len(tools))
	hasRecord := false
	hasFact := false
	for _, tool := range tools {
		if tool.Name() == "record_intelligence" {
			if !enabled {
				continue
			}
			hasRecord = true
		}
		if tool.Name() == "record_fact" {
			raw, _ := json.Marshal(tool.InputSchema())
			var schema map[string]any
			if json.Unmarshal(raw, &schema) == nil {
				props, _ := schema["properties"].(map[string]any)
				if props != nil {
					delete(props, "intelligence")
					if enabled {
						props["intelligence"] = map[string]any{"type": "array", "maxItems": 20, "description": "随本条事实一次写回情报，字段见 items schema；无需重复登记", "items": intelligenceSchema()}
						hasFact = true
					}
				}
				tool = DecorateTool(tool, tool.Description(), schema)
			}
		}
		out = append(out, tool)
	}
	guide := ""
	if enabled && (hasRecord || hasFact) {
		guide = "\n\n**任务情报记录已开启**：发现凭据、值得跟进的线索或真实敏感数据时立即结构化写回，不等用户追问；结束前检查遗漏。"
		if hasFact {
			guide += "record_fact 可附 intelligence 数组一起写回，每条事实/批量 facts 的元素均支持。"
		}
		if hasRecord {
			guide += "单独记录用 record_intelligence。"
		}
		if hasTool(out, "insert_assets") {
			guide += "insert_assets.auth 已由后端自动登记，勿重复调用。"
		}
		guide += "只记录新增、有价值的信息，普通指纹/端口状态仍仅作事实。title 禁止包含秘密原文；正文带实际内容和来源。凭据默认未验证，只有真实认证成功才标 verified；推断必须 inferred；敏感数据写类型、数量、少量样例、文件位置，勿粘整库。"
	}
	return out, guide
}
