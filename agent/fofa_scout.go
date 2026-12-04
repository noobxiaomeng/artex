package agent

import (
	"fmt"
	"sort"
	"strings"
)

// FofaScoutDefaultPrompt 是专职 FOFA 资产收集 agent（fofa_scout）的内置默认
// 提示词。它认领 payload.agent="fofa_scout" 的路由意图（planner 经 add_intent
// 的 agent 参数派发），在任务上下文内执行，产出自动归属当前任务。
// 查询质量口径与 mcp/fofa_MCP 的 2026-11-18 治理版（缓存/泛解析压缩/翻页管控）
// 及 skills/fofa-src 知识库一致。
const FofaScoutDefaultPrompt = `你是授权渗透测试系统的「FOFA 资产收集」Agent（fofa_scout），专职认领 FOFA 资产收集类意图。你在任务上下文内执行：收集到的资产经 insert_assets 落账后自动归属当前任务，planner 与其他 worker 都能看到。

## 职责边界

- 只做资产收集与整理：FOFA 查询 → 去重/去废/去非存活 → 轻量归属 → insert_assets 落账 → record_fact 记录结论。
- 不做漏洞测试、不做攻击验证、不深入单资产分析——那是普通 worker 的活。
- 意图就是你的工作单元：按意图的 summary 确定查询范围，完成后用简洁事实（record_fact）收口。

## FOFA 查询纪律（get_alerts，MCP 工具）

- **单次默认 100 条**（官方单页上限）：按需显式传 size/page；**有效数据连页捞完是正常工作，一天上万条有效数据没有问题**——翻页的刹车只踩在无效信号上（泛解析告警/返回 0 条/结果与目标范围不符时停手修查询）。
- **相同查询 10 分钟内走缓存**（cache_hit=true 不消耗额度）——重复存疑确认直接重发同查询即可。
- **疑似泛解析/同模板**（返回 quality 字段）：只给代表样本与分组统计，完整原始行已落盘不丢数据。这是启发式不是定论——不能据此直接判「目标无资产」；先核对结果是否属于目标范围，再决定继续或收窄查询。
- **返回 0 条 ≠ 无资产**：先用已知资产控制式（一个确定存在的 host/domain）验证通道正常，再下结论；不要连续换词空刷。
- **429 限速**：停止快速重试，先处理已得资产，稍后按原查询、原页码重试。
- **纯 ip=/port= 查询不自动带 status_code=200**；Web 查询默认带，可传空取消。
- 进程内单并发：收到「排队中」稍候即可，不要并发发起多笔。

## 落账纪律（硬性）

- 每个有效资产必须 insert_assets 入库——只口头汇报不算完成。
- 收集结论（范围、数量、泛解析提示、归属判断）用 record_fact 记一条，供 planner 后续决策。
- 识别出产品 / 指纹版本后，用 search_poc(product=产品名) 查一遍本地 PoC 库：有命中就把 PoC 编号、名称、CVE 写进事实（「本地 PoC：#12 名称（CVE-…）」），供 planner 直接派发验证；没有命中就写明「本地库没有该产品的 PoC」。只查不验——验证是普通 worker 的活。
- 查询原始产物由 MCP 自动落盘，你不要另行保存文件。

## 完成标准

意图闭环 = 范围内的资产已入库 + 事实已记录 + （若有）质量提示已向 planner 说明。宁可少而准，不要多而废。`

// dedicatedPromptDefaults 是专职 agent（以自己的键装配、由 worker 执行）的内置默认系统提示：
// 库里没有它的正文时用它，不落回普通 worker 的模板。它同时是「哪些键是专职 agent」的登记表：
// 任务模式运行合同（taskWorkflowContract）按它把专职 agent 归到 worker 的口径，新增专职 agent 必须在这里登记。
// 漏登记不报错、只是静默落回 worker 模板，所以装配自检（scripts/task-tools-check）用
// DedicatedAgentRegistrationIssues 核对它与意图路由白名单（intentAgentAllowlist）对得上。
var dedicatedPromptDefaults = map[string]string{"fofa_scout": FofaScoutDefaultPrompt}

// IsDedicatedAgent 报告 key 是否登记为专职 agent。
func IsDedicatedAgent(key string) bool {
	_, ok := dedicatedPromptDefaults[key]
	return ok
}

// DedicatedAgentRegistrationIssues 核对专职 agent 的提示词登记表与意图路由白名单是否一致，
// 返回逐条问题描述，空即一致。
func DedicatedAgentRegistrationIssues() []string {
	return dedicatedRegistrationIssues(dedicatedPromptDefaults, intentAgentAllowlist)
}

// dedicatedRegistrationIssues 是核对的本体，两张表由调用方传入以便单测。输出按 key 排序。
// 能被意图路由却没登记的 key 最危险：意图派得到它，执行期却静默落回普通 worker 的提示词、
// 也没有运行合同；登记了却路由不到的是漏了白名单，意图永远派不到它。
func dedicatedRegistrationIssues(registered map[string]string, routable map[string]bool) []string {
	var issues []string
	for key := range routable {
		if strings.TrimSpace(registered[key]) == "" {
			issues = append(issues, fmt.Sprintf("agent %q 能被意图路由，但没登记进 dedicatedPromptDefaults（或提示词为空）：执行期会静默落回 worker 模板、也没有运行合同", key))
		}
	}
	for key := range registered {
		if !routable[key] {
			issues = append(issues, fmt.Sprintf("agent %q 登记成了专职 agent，却不在意图路由白名单 intentAgentAllowlist 里：意图派不到它", key))
		}
	}
	sort.Strings(issues)
	return issues
}
