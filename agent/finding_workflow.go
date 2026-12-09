package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func findingIDGuidanceFor(tools []actool.CoreTool) string {
	guide := "\n\n**漏洞编号约定**：finding_id 是独立漏洞记录 ID；finding_node_id 是探索节点 ID。"
	queries := make([]string, 0, 4)
	for _, name := range []string{"list_findings", "list_task_findings", "node_detail", "get_task_node_detail"} {
		if hasTool(tools, name) {
			queries = append(queries, name)
		}
	}
	if len(queries) > 0 {
		guide += strings.Join(queries, " / ") + " 的 id 保留为探索节点 ID，应从同一返回的 finding_id 读取独立编号。"
	}
	if hasTool(tools, "get_finding_traffic") || hasTool(tools, "bind_finding_traffic") {
		guide += "流量证据工具使用独立 finding_id。"
	}
	if hasTool(tools, "update_finding_report") {
		guide += "旧 update_finding_report 的 finding_id 参数仍传 finding_node_id。"
	}
	if hasTool(tools, "report_finding") {
		guide += "不要把 report_finding 第一行的数字用于证据工具。"
	}
	return guide + "编号错误时核对来源，不要猜测其他数字。"
}

// The server supplies the persisted setting. A missing setting/host is off.
// Consulted at assembly and again on writes so an already-running session
// cannot keep binding after the user switches the feature off.
var FindingTrafficBindingEnabled func() bool

func findingTrafficBindingEnabled() bool {
	return FindingTrafficBindingEnabled != nil && FindingTrafficBindingEnabled()
}

// Applied after ToolResolve: user descriptions and prompts remain intact, while
// all actual reporters (including Planner and custom chat agents) see the same
// API contract. Disabled/unbound tools are never reintroduced here.
func findingWorkflowTools(agentKey string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	if !findingTrafficBindingEnabled() {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			if tool.Name() == "bind_finding_traffic" {
				continue
			}
			if agentKey == "reporter" && (tool.Name() == "traffic_search" || tool.Name() == "traffic_get" || tool.Name() == "traffic_blob") {
				continue
			}
			switch tool.Name() {
			case "report_finding", "add_hint", "add_task_hint":
				// Work on a copy: toggling back on must restore the original schema.
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				if json.Unmarshal(raw, &schema) == nil {
					stripTrafficParameters(schema)
					tool = DecorateTool(tool, tool.Description(), schema)
				}
			}
			out = append(out, tool)
		}
		return out, ""
	}
	out := append([]actool.CoreTool(nil), tools...)
	has := map[string]bool{}
	for i, tool := range out {
		has[tool.Name()] = true
		note := ""
		switch tool.Name() {
		case "report_finding":
			note = "\n默认由报告 Agent 在编写报告前核对并绑定流量。上报者在 evidence 中保留验证命令、关键输出、已有的真实流量 ID 及其用途，供报告 Agent 对照执行记录核实；无需为绑定额外查包。兼容显式即时绑定：traffic_refs 或 evidence_hint_id 可提交已核实的引用，后者读取本任务指定 hint 的结构化引用；任一无效则本次上报全部失败。TCP/无包不需要这些可选参数。返回 finding_id 与 finding_node_id 分别表示独立记录和探索节点。复现步骤明确时可在可选的 reproduction 里按步骤顺带提交（入口 / 前置条件 / 每步的请求、响应、预期与证明点）；步骤里的 traffic_id 必须在本次 traffic_refs 内，否则复现不保存、漏洞照常登记，返回的 reproduction_status 会说明原因。没有实际执行并确认过的步骤就省略。"
		case "add_hint", "add_task_hint":
			note = "\n交接已确认漏洞时，在对应提示的 traffic_refs 中保留已核实流量的 ID、用途、说明和顺序（单条放顶层，批量放对应 hints 元素），并在 text 中说明它证明的具体漏洞。调用方不能只交接文字而丢弃已有流量引用。未核实的候选不能作为证据传递。"
		case "get_finding_traffic", "bind_finding_traffic", "set_finding_reproduction", "list_findings", "list_task_findings", "node_detail", "get_task_node_detail", "update_finding_report":
			note = findingIDGuidanceFor(tools)
		}
		if note != "" {
			out[i] = DecorateTool(tool, tool.Description()+note, tool.InputSchema())
		}
	}
	guidance := ""
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		guidance = "\n\n**流量证据交接（可选）**：自动绑定默认由报告 Agent 在漏洞入库后、编写报告前完成。上报/交接材料保留验证命令、关键输出、已有真实流量 ID 及其用途，任务中带 intent_id，便于报告 Agent 追溯；不必为了绑定额外查包。Auto / Planner 代为上报时不要丢弃执行者已有的引用。"
		for _, name := range []string{"add_hint", "add_task_hint"} {
			if has[name] {
				guidance += name + " 可用 traffic_refs 交接。"
			}
		}
		if has["report_finding"] {
			guidance += "显式即时绑定兼容 report_finding 的 traffic_refs / evidence_hint_id。"
		}
		guidance += "TCP 或无包时正常登记，不能猜测 ID，也不能仅为补包重复探测。"
		if has["add_task_hint"] && !has["add_hint"] {
			guidance += "\n平台对话没有任务上下文时，通过 add_task_hint 向已有对应任务交接，由任务 Agent 登记。"
			if has["list_task_findings"] {
				guidance += "用 list_task_findings 核对结果。"
			}
		}
		if has["prove_goal"] || has["goal_met"] {
			guidance += "\n判定目标完成前，先完成本次已有证据的上报/交接。不要在证据交接尚未完成时仅因文字漏洞已登记就结束任务、取消 Worker；无包不要求等待或强行抓包。"
		}
	}
	if has["update_finding_report"] && has["bind_finding_traffic"] && has["get_finding_traffic"] {
		guidance += "\n\n**报告前自动关联流量（已开启）**：你负责为本次触发的漏洞核对并绑定流量，再撰写报告。先从触发材料或当前可用的漏洞详情工具取得明确的 finding_id 与 finding_node_id。读取漏洞详情、对应意图的执行记录及已有证据清单，优先使用上报者交接的真实 ID。"
		if has["traffic_search"] && has["traffic_get"] {
			guidance += "HTTP 验证可用 traffic_search 筛选候选，再用 traffic_get 逐条核实请求/响应确实支持该漏洞；域名和时间只用于筛选，不证明归属。"
		} else if has["traffic_get"] {
			guidance += "有完整真实流量 ID 时用 traffic_get 核实请求/响应确实支持该漏洞。"
		}
		guidance += "将确认的证据按复现顺序用 bind_finding_traffic(finding_id, traffic_refs) 关联，选择 baseline / proof / verification / supporting 并说明用途。只能操作本次漏洞，不重复创建漏洞或重新探测目标。绑定成功后重新调用 get_finding_traffic 获取最新 version，读取所需正文，再将实际读取的 version 作为 evidence_version 传给 update_finding_report（其 finding_id 参数仍用 finding_node_id）。已有绑定不必重复追加。TCP、未采集、工具不可用或没有确切匹配时，跳过自动绑定，依据文字/命令证据正常写报告并说明原因，不得为凑齐流量而猜测。绑定失败不宣称成功；保留已有证据并在报告说明未绑定原因。"
	}
	if has["set_finding_reproduction"] {
		guidance += "\n\n**结构化复现（可选）**：set_finding_reproduction(finding_id, reproduction) 把一个漏洞的复现过程存成结构化记录：入口、前置条件、逐步的请求 / 响应 / 预期 / 证明点，每一步可挂该漏洞已绑定的流量（traffic_id）或本任务的请求重发留档（replay_id）。只在执行记录里已有明确步骤时调用，只写实际执行并确认过的内容，不为凑步骤重新探测。引用不合法会整体拒绝，漏洞与报告不受影响；已有人工编辑的版本不会被覆盖，此时不要重试。"
	}
	if guidance != "" || has["get_finding_traffic"] || has["update_finding_report"] {
		guidance += "\n\n**流量 ID 约定**：流量页面展示/复制的流量 ID 与证据引用使用同一原始字符串。它不是列表行号，不随分页、排序或筛选变化。不要改写、截短或猜测 ID；报告引用流量证据时保留对应完整 ID，方便从流量页面检索。"
		if has["traffic_get"] {
			guidance += "用户交接完整 ID 时优先直接用 traffic_get 读取并核实。"
		}
		guidance += findingIDGuidanceFor(tools)
	}
	return out, guidance
}

func stripTrafficParameters(schema map[string]any) {
	props, _ := schema["properties"].(map[string]any)
	delete(props, "traffic_refs")
	delete(props, "evidence_hint_id")
	if required, ok := schema["required"].([]any); ok {
		kept := required[:0]
		for _, key := range required {
			if key != "traffic_refs" && key != "evidence_hint_id" {
				kept = append(kept, key)
			}
		}
		schema["required"] = kept
	}
	if hints, ok := props["hints"].(map[string]any); ok {
		if items, ok := hints["items"].(map[string]any); ok {
			stripTrafficParameters(items)
		}
	}
}

// HintTrafficSchema is shared by the task-local and cross-task hint tools.
func HintTrafficSchema() map[string]any {
	return map[string]any{"type": "array", "maxItems": db.MaxTrafficRefsPerFinding, "description": "可选：已核实且对应本提示中具体漏洞的流量引用，保留顺序；交接后 report_finding 可传 evidence_hint_id 携带这些引用。", "items": obj(map[string]any{"traffic_id": str("真实流量 ID"), "role": str("baseline / proof / verification / supporting"), "note": str("该流量支持什么结论")}, "traffic_id")}
}

func (t *ToolSet) findingRefsFromHint(hintID int64, explicit []db.TrafficRef) ([]db.TrafficRef, error) {
	if hintID <= 0 {
		return db.NormalizeTrafficRefs(explicit)
	}
	n, err := t.ts.GetNode(hintID) // local store only: inherited hints cannot supply evidence
	if err != nil {
		return nil, err
	}
	if n == nil || n.Kind != db.KindHint {
		return nil, fmt.Errorf("evidence_hint_id=%d 必须是本任务的提示节点（继承提示不可直接用于绑定）", hintID)
	}
	var payload struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return nil, err
	}
	return db.NormalizeTrafficRefs(append(append([]db.TrafficRef{}, explicit...), payload.Refs...))
}
