package agent

import (
	"encoding/json"

	"github.com/Autumn-27/artex/db"
)

// ReproductionSchema 是「结构化复现」的参数定义。report_finding 的 reproduction 与
// set_finding_reproduction 工具共用这一份：模型在两处看到的是同一个契约。
// 字段形态与 zym200422/ARTEX 的 Reproduction 对齐（entry_point / prerequisites / steps）。
func ReproductionSchema() map[string]any {
	return obj(map[string]any{
		"entry_point": str("可选：入口，地址或一句话说明（如 https://target.example/profile）"),
		"prerequisites": map[string]any{
			"type": "array", "items": str("一条前置条件"),
			"description": "可选：复现的前提（账号类型、登录状态、参数来源……），一条一项",
		},
		"steps": map[string]any{
			"type":        "array",
			"description": "按执行顺序的复现步骤。只写你实际执行并确认过的；不要为了凑步骤重新探测目标。",
			"items": obj(map[string]any{
				"traffic_id": str("可选：这一步对应的流量 ID，必须是本次 traffic_refs（或该漏洞已绑定）里的真实 ID；引用未绑定的流量会让整个复现不保存"),
				"replay_id":  idp("可选：这一步对应的请求重发留档编号（本任务的留档记录）"),
				"request":    str("可选：这一步的请求原文（原始 HTTP 报文或 curl 命令）；有 traffic_id 时可省略"),
				"response":   str("可选：这一步的响应原文或关键片段；有 traffic_id 时可省略"),
				"expected":   str("可选：预期看到什么"),
				"proves":     str("必填：这一步证明了什么（与漏洞结论的关系）"),
			}, "proves"),
		},
	}, "steps")
}

// decodeReproduction 解 report_finding 的 reproduction 参数。没给、给了 null 或空对象都返回 nil
// （模型常会顺手带一个空字段，这种当没给，不为它报「跳过」）。格式不对时返回一个空结构与错误：
// 调用方照常登记漏洞，复现会被判为不合法而不保存，返回里写明真实原因。
func decodeReproduction(raw json.RawMessage) (*db.FindingReproduction, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err == nil && len(probe) == 0 {
		return nil, nil
	}
	var value db.FindingReproduction
	if err := json.Unmarshal(raw, &value); err != nil {
		return &db.FindingReproduction{}, err
	}
	return &value, nil
}
