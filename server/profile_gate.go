package server

import (
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/taskprofile"
	actool "github.com/Autumn-27/norma/tool"
)

// 本文件是 server 侧「档位对既有能力通道的取舍」的唯一实现点，目前有两件事：
//
//  1. 红队档禁掉了 fofa-src 技能与 fofa MCP 时，整条 fofa_scout 专职通道跳过：不装配
//     专职 slot、不往 planner/worker 提示里写 FOFA 路由（评审 #35 裁定 5）。装配 slot
//     与提示词各看一次档位 Runtime，判据是同一条：fofa-src 在 disabled_skills 里，或者
//     fofa 在 disabled_mcp 里。
//  2. 红队档的 key 集中定义在这里——创建入口的拦截与上面那条判据用同一个常量。
//  3. add_intent 的参数说明里也在教「FOFA 意图必须带 agent=fofa_scout」，通道禁用时那几段
//     同样要收走，否则 planner 会照着写没人认领的意图。

// redteamProfileKey 是红队（内网）档的 key。它同时出现在内嵌 yaml 目录里，两处必须一致；
// taskprofile.Keys() 是目录的权威来源，这里只是一个「要在代码里按名字特判」的常量。
const redteamProfileKey = "redteam"

// fofaChannelSkill / fofaChannelMCP 是 FOFA 专职通道依赖的两条禁用项名。任何一个被当前
// 档位禁掉，这条通道就整建制失效——它的提示词通篇依赖 get_alerts 与 fofa-src 的打法库。
const (
	fofaChannelSkill = "fofa-src"
	fofaChannelMCP   = "fofa"
)

// fofaScoutChannelEnabled 报告当前档位是否还该装配 fofa_scout 通道。nil（未挂档位的老任务）
// 与空 Key 一律视为「没有禁用项」，与改造前一致；只有档位显式禁掉 fofa-src 或 fofa 才跳过。
func fofaScoutChannelEnabled(rt *taskprofile.Runtime) bool {
	if rt == nil || rt.Key == "" {
		return true
	}
	for _, name := range rt.DisabledSkills {
		if name == fofaChannelSkill {
			return false
		}
	}
	for _, name := range rt.DisabledMCP {
		if name == fofaChannelMCP {
			return false
		}
	}
	return true
}

// appendFofaScoutSlot 按档位决定是否给任务装配专职 FOFA slot。rt 是 Engine.Run 刚从库里
// 装出来的档位 Runtime：nil 表示未挂档位的老任务，此时照旧装配（与改造前一致）。
//
// slot 装配发生在启动判点之后、registerTaskRoutines 之前，所以「快照读不到」的任务根本走不
// 到这里（Engine.Run 已经拒绝启动），不需要在这里再做一次失效关闭。
func (e *Engine) appendFofaScoutSlot(rt *taskprofile.Runtime, slots []WorkerSlot) []WorkerSlot {
	if e == nil || e.m == nil {
		return slots
	}
	if !fofaScoutChannelEnabled(rt) {
		return slots
	}
	if !e.m.fofaScoutAgentEnabled() {
		return slots
	}
	return append(slots, WorkerSlot{Name: FofaScoutSlotName, AgentKey: FofaScoutAgentKey})
}

// ---- 提示词侧：档位变体正文 ----

// fofaRoutingNeedle 是「这段文字属于 FOFA 通道说明」的判据（小写比较）。用「fofa」一个词
// 而不是具体句子：该通道的说明分散在 v1 路由段、v2 传参纠偏段与 worker 口径段三处，
// 逐句维护既脆又容易漏；而红队档里任何提到 FOFA 的段落都不该留（通道已整建制禁用）。
const fofaRoutingNeedle = "fofa"

// splitProfileVariantKey 拆出 "<agent>.<variant>" 形态的提示词 key。变体名不校验：不在
// 变体表里的组合由 profileVariantBody 返回 not found，渲染层照旧回落基础模板正文。
func splitProfileVariantKey(key string) (base, variant string, ok bool) {
	// 用最后一个点切：基础 agent key 目前不含点，但写死「最后一个点」可以容忍将来出现
	// 带点的基础 key。
	idx := strings.LastIndex(key, ".")
	if idx <= 0 || idx == len(key)-1 {
		return "", "", false
	}
	return key[:idx], key[idx+1:], true
}

// profileVariantBody 由基础模板派生档位变体正文。
//
// 目前只有 redteam 变体需要派生，且只对 planner 与 worker 两类正文：FOFA 路由段本来就只
// 追加在这两个 agent 的正文里（server/fofa_scout.go 的 appendFofaRoutingPrompts）。它的
// FOFA 通道被禁用后，正文里所有 FOFA 段落必须消失，其余正文（含人写的内容）原样保留。
//
// 没有可剔除的段落时返回 not found（生搬一份一模一样的变体只会让渲染路径无谓多走一层），
// 渲染层据此回落基础模板。其它 agent（reporter/goals/mainagent/…）一律不派生：它们的
// 正文里不该有路由段，多一层派生只会让「reporter 截图附录」这类按基础 key 生效的附加逻辑
// 在变体路径上被悄悄跳过。
func profileVariantBody(agentKey, variant, body string) (string, bool) {
	if variant != redteamProfileKey || strings.TrimSpace(body) == "" {
		return "", false
	}
	if agentKey != "planner" && agentKey != "worker" {
		return "", false
	}
	paragraphs := strings.Split(body, "\n\n")
	kept := make([]string, 0, len(paragraphs))
	dropped := false
	for _, para := range paragraphs {
		if strings.Contains(strings.ToLower(para), fofaRoutingNeedle) {
			dropped = true
			continue
		}
		kept = append(kept, para)
	}
	if !dropped {
		return "", false
	}
	return strings.TrimRight(strings.Join(kept, "\n\n"), "\n"), true
}

// profilePromptOverride 是 agent.PromptOverride 的派生层：先把 "<agent>.<variant>" 拆开，
// 用基础 agent 的模板做原料，再按变体改写。基础模板缺失/为空时一律不接管——渲染层会回落
// 到代码默认正文，那里没有被追加过路由段的副本。
func profilePromptOverride(lookup func(string) (string, bool), key string) (string, bool) {
	base, variant, isVariant := splitProfileVariantKey(key)
	if !isVariant {
		return "", false
	}
	body, ok := lookup(base)
	if !ok || strings.TrimSpace(body) == "" {
		return "", false
	}
	return profileVariantBody(base, variant, body)
}

// ---- 工具说明侧：add_intent 的 FOFA 路由参数 ----

// stripFofaRoutingTools 在档位禁用整条 FOFA 通道时，把 add_intent 上的 FOFA 路由参数与
// 相关说明抹掉。工具 schema 同样是进 planner 的正文：留着「必须带 agent=fofa_scout」而
// slot 根本没装配，等于指示 planner 把意图写成没人认领的死信。
//
// 未挂档位/未禁用时原样返回入参（同一个 slice、同一批对象），产物与改造前逐字节等价。
// 位置与三张禁用表一致：跟在 ToolResolve（含 DB 描述覆盖）之后，提示词派生之前。
func stripFofaRoutingTools(rt *taskprofile.Runtime, tools []actool.CoreTool) []actool.CoreTool {
	if fofaScoutChannelEnabled(rt) || len(tools) == 0 {
		return tools
	}
	scrubbed := false
	for _, t := range tools {
		if t != nil && toolMentionsFofaRouting(t) {
			scrubbed = true
			break
		}
	}
	if !scrubbed {
		return tools
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if t == nil || !toolMentionsFofaRouting(t) {
			out = append(out, t)
			continue
		}
		out = append(out, withoutFofaRouting(t))
	}
	return out
}

// toolMentionsFofaRouting 报告某个工具的描述或参数说明里是否还在教 FOFA 路由。
func toolMentionsFofaRouting(t actool.CoreTool) bool {
	if mentionsFofa(t.Description()) {
		return true
	}
	return schemaMentionsFofa(t.InputSchema())
}

func mentionsFofa(s string) bool {
	return strings.Contains(strings.ToLower(s), fofaRoutingNeedle)
}

func schemaMentionsFofa(node any) bool {
	switch v := node.(type) {
	case map[string]any:
		for key, value := range v {
			if mentionsFofa(key) || schemaMentionsFofa(value) {
				return true
			}
		}
	case []any:
		for _, value := range v {
			if schemaMentionsFofa(value) {
				return true
			}
		}
	case string:
		return mentionsFofa(v)
	}
	return false
}

// withoutFofaRouting 返回抹掉 FOFA 路由后的同一个工具：
//   - 删掉顶层 agent 参数（它的白名单里只有 fofa_scout，当前任务里没有合法取值）；
//   - 删掉 intents 元素上的 agent 字段（批量形式的同一路由）；
//   - 描述与其余参数说明里提到 FOFA 的句子整句剔除，其余文字原样保留。
//
// 这是对模型可见面的收窄，不改工具的 Call：即使模型硬传 agent，白名单与 payload 校验仍在。
func withoutFofaRouting(t actool.CoreTool) actool.CoreTool {
	desc := dropFofaSentences(t.Description())
	schema := scrubFofaRoutingSchema(t.InputSchema())
	return agent.DecorateTool(t, desc, schema)
}

// dropFofaSentences 按中文句号切句，剔除提到 FOFA 的句子，其余原样拼回。
func dropFofaSentences(s string) string {
	if !mentionsFofa(s) {
		return s
	}
	parts := strings.Split(s, "。")
	kept := make([]string, 0, len(parts))
	for _, part := range parts {
		if mentionsFofa(part) {
			continue
		}
		kept = append(kept, part)
	}
	joined := strings.Join(kept, "。")
	// 原串以句号结尾且最后若干句被剔除时，补回句号，免得留下悬空的逗号/冒号。
	if strings.HasSuffix(s, "。") && joined != "" && !strings.HasSuffix(joined, "。") {
		joined += "。"
	}
	return joined
}

// scrubFofaRoutingSchema 深拷贝 schema 并删掉 FOFA 路由参数与相关说明。返回新 map，不就地
// 改入参（入参可能来自缓存的工具实例，被多个任务共享）。
func scrubFofaRoutingSchema(schema map[string]any) map[string]any {
	if schema == nil {
		return nil
	}
	copied, ok := scrubSchemaNode(schema).(map[string]any)
	if !ok {
		return schema
	}
	props, ok := copied["properties"].(map[string]any)
	if !ok {
		return copied
	}
	delete(props, "agent")
	if intents, ok := props["intents"].(map[string]any); ok {
		if items, ok := intents["items"].(map[string]any); ok {
			if iprops, ok := items["properties"].(map[string]any); ok {
				delete(iprops, "agent")
			}
		}
	}
	return copied
}

// scrubSchemaNode 深拷贝 schema 节点，并把提到 FOFA 的字符串按句剔除。
func scrubSchemaNode(node any) any {
	switch v := node.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, value := range v {
			if mentionsFofa(key) {
				continue
			}
			out[key] = scrubSchemaNode(value)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, value := range v {
			out[i] = scrubSchemaNode(value)
		}
		return out
	case string:
		return dropFofaSentences(v)
	default:
		return v
	}
}
