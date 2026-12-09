package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"runtime/debug"
	"strings"

	"github.com/Autumn-27/artex/internal/toolguard"
	"github.com/Autumn-27/artex/taskprofile"
	actool "github.com/Autumn-27/norma/tool"
)

// DeferredInfo carries the deferred-tools wiring an agent needs to build its
// Options: the MCP tool names whose schemas are withheld, the subset listed in the
// global system-prompt block (non-skill-gated), and the shared session unlock set.
// UnlockSkill unlocks a named skill's MCPs — hosts call it to rebuild the unlock set
// from history on a resumed session (design doc C2).
type DeferredInfo struct {
	IntelligenceGuidance string
	CaseGuidance         string // independent of optional traffic binding

	FindingGuidance   string            // derived from the final permitted tools, including DB overrides
	PocGuidance       string            // 「本地 PoC 库优先」的代码级取向；最终工具集里有 search_poc 才有
	VulnIntelGuidance string            // 「离线漏洞库」的代码级取向；最终工具集里有 search_cve 才有
	Deferred          []string          // all MCP tool names (schema withheld)
	GlobalNames       []string          // MCP names to list in the system-prompt block
	Unlock            *actool.UnlockSet // shared call-gate; nil when no MCP tools
	UnlockSkill       func(skillName string)
	VisibleSkills     []string // skills actually loaded for this agent
	RuntimeGuidance   string   // generated from the final resolved tool set
}

// ToolAugment, if set, returns the EXTRA tools an agent should see beyond its
// built-in base set — the agent's visible skills (packed into one Skill meta-tool)
// and visible MCP servers (expanded to mcp__server__tool). It also returns the
// DeferredInfo describing how those MCP tools are deferred/gated. The server wires
// it to the PG agent_visibility table. cleanup releases any spawned MCP clients.
//
// When nil, agents run with only their built-in tools — behavior is unchanged
// until a user assigns a skill/MCP to the agent in the UI.
var ToolAugment func(ctx context.Context, agentKey string) (extra []actool.CoreTool, def DeferredInfo, cleanup func())

// AugmentTools returns base plus the agent's visible skill/MCP tools, the
// DeferredInfo, and a cleanup func the caller must defer (closes MCP clients).
// Built-in tools are resolved together with DB bindings; MCP/skill tools without
// rows pass through. The returned guidance is derived only after that resolution.
func AugmentTools(ctx context.Context, agentKey string, base []actool.CoreTool) ([]actool.CoreTool, DeferredInfo, func()) {
	var (
		def     DeferredInfo
		cleanup = func() {}
		out     = base
	)
	if ToolAugment != nil {
		var extra []actool.CoreTool
		var cl func()
		extra, def, cl = ToolAugment(ctx, agentKey)
		if cl != nil {
			cleanup = cl
		}
		if len(extra) > 0 {
			out = append(append([]actool.CoreTool{}, base...), extra...)
		}
	}
	out, def = resolveVisibleTools(ctx, agentKey, out, def)
	return out, def, cleanup
}

// ResolveTools applies the DB binding/description/schema layer to a caller's
// already-selected base tools without adding visible Skill/MCP/host tools. It is
// used by the small goals decomposer, whose contract intentionally stays limited
// to goal, constraint and scope writes while still honoring the same UI bindings.
func ResolveTools(ctx context.Context, agentKey string, base []actool.CoreTool) ([]actool.CoreTool, DeferredInfo) {
	selected := make(map[string]bool, len(base))
	for _, t := range base {
		if t != nil {
			selected[t.Name()] = true
		}
	}
	out := withoutNilTools(base)
	if ToolResolve != nil {
		out = ToolResolve(ctx, agentKey, out)
	}
	// 档位过滤必须在这里、而不在 ToolResolve 之前：ToolResolve 会注入领域工具与 5 个
	// shell_*（server/assembly.go），在它之前过滤对注入的工具完全不设防。白名单随后只
	// 保留调用方 base 里原有的名字，挡不住 base 里本来就有的被禁工具，所以这一处不能省。
	out = FilterToolsByProfile(taskprofile.RuntimeFrom(ctx), out)
	// Resolution may add DB-bound domain or interactive-shell tools for general
	// agents. This entry point only decorates/filters the caller's selected base.
	filtered := make([]actool.CoreTool, 0, len(out))
	for _, t := range out {
		if t != nil && selected[t.Name()] {
			filtered = append(filtered, t)
		}
	}
	return finalizeTools(agentKey, filtered, DeferredInfo{})
}

func resolveVisibleTools(ctx context.Context, agentKey string, base []actool.CoreTool, def DeferredInfo) ([]actool.CoreTool, DeferredInfo) {
	out := withoutNilTools(base)
	// DB tools table has the final say on built-in tools: drop unbound/disabled
	// rows and apply description/schema/default overrides. MCP/skill/host tools
	// without rows pass through untouched.
	if ToolResolve != nil {
		out = ToolResolve(ctx, agentKey, out)
	}
	// 档位过滤必须紧跟在 ToolResolve 之后：它往里注入了领域工具与 shell_*，而 ToolAugment
	// 的 extra（技能/MCP 工具）在进来之前已经并入 base。放在 ToolResolve 之前等于对注入的
	// 工具不设防。之后几步（historicalFindingCaseTools / findingWorkflowTools /
	// findingCaseWorkflow / intelligenceWorkflow / finalizeTools）只删不增，而且提示词要按
	// 最终工具集派生——早一步过滤，提示词就不会再提到被禁的工具。
	out = FilterToolsByProfile(taskprofile.RuntimeFrom(ctx), out)
	out = withoutNilTools(out)
	if agentKey == "reporter" && isFindingCaseReview(ctx) {
		out = historicalFindingCaseTools(out)
	}
	out, def.FindingGuidance = findingWorkflowTools(agentKey, out)
	out, def.CaseGuidance = findingCaseWorkflow(agentKey, out)
	out, def.IntelligenceGuidance = intelligenceWorkflow(ctx, out)
	out, def.PocGuidance = pocWorkflowTools(out)
	out, def.VulnIntelGuidance = vulnIntelWorkflowTools(out)
	if agentKey == "reporter" && isFindingCaseReview(ctx) {
		def.FindingGuidance = ""
		def.CaseGuidance += historicalFindingReviewGuidanceFor(out)
	}
	return finalizeTools(agentKey, out, def)
}

func finalizeTools(agentKey string, tools []actool.CoreTool, def DeferredInfo) ([]actool.CoreTool, DeferredInfo) {
	tools = withoutNilTools(tools)
	available := make(map[string]bool, len(tools))
	for _, t := range tools {
		available[t.Name()] = true
	}
	deferred := make([]string, 0, len(def.Deferred))
	for _, name := range uniqueStrings(def.Deferred) {
		if available[name] {
			deferred = append(deferred, name)
		}
	}
	def.Deferred = deferred
	deferredNames := make(map[string]bool, len(deferred))
	for _, name := range deferred {
		deferredNames[name] = true
	}
	global := make([]string, 0, len(def.GlobalNames))
	for _, name := range uniqueStrings(def.GlobalNames) {
		if deferredNames[name] {
			global = append(global, name)
		}
	}
	def.GlobalNames = global
	if !available["Skill"] {
		def.VisibleSkills = nil
	} else {
		def.VisibleSkills = uniqueStrings(def.VisibleSkills)
	}
	def.RuntimeGuidance = runtimeCapabilityGuidance(agentKey, tools, def) + taskWorkflowContract(agentKey)
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		out = append(out, guardPanic(t))
	}
	return out, def
}

func withoutNilTools(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if t != nil {
			out = append(out, t)
		}
	}
	return out
}

func runtimeCapabilityGuidance(agentKey string, tools []actool.CoreTool, def DeferredInfo) string {
	deferred := make(map[string]bool, len(def.Deferred))
	for _, name := range def.Deferred {
		deferred[name] = true
	}
	available := make([]string, 0, len(tools))
	seen := map[string]bool{}
	for _, t := range tools {
		if t == nil || deferred[t.Name()] || seen[t.Name()] {
			continue
		}
		seen[t.Name()] = true
		available = append(available, t.Name())
	}
	// 无领域工具、无延迟工具、无可见 Skill 时整个块保持沉默：纯 SDK 默认
	// 工具的会话（普通 chat/auto 等）没有需要宣告的装配差异，避免提示膨胀。
	if len(available) == 0 && len(def.GlobalNames) == 0 && len(def.VisibleSkills) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【本轮领域/显式工具】以下清单来自当前 agent 的最终工具装配结果；调用时以本轮实际工具 schema 为准。SDK 自动提供的辅助工具遵循其实际 schema，本表不枚举这些辅助工具。")
	b.WriteString("\n角色：" + agentKey)
	if len(available) > 0 {
		b.WriteString("\n已装配工具：" + strings.Join(available, ", "))
	} else {
		b.WriteString("\n已装配领域工具：无")
	}
	if len(def.GlobalNames) > 0 {
		b.WriteString("\n可按需发现的延迟工具：" + strings.Join(uniqueStrings(def.GlobalNames), ", "))
		b.WriteString("；先用 SearchExtraTools 查 schema，再用 ExecuteExtraTool 调用。")
	}
	if len(def.VisibleSkills) > 0 {
		b.WriteString("\n可见 Skill：" + strings.Join(uniqueStrings(def.VisibleSkills), ", ") + "；只有这些 Skill 可装载。")
	} else {
		b.WriteString("\n可见 Skill：无。")
	}
	return b.String()
}

func uniqueStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func hasTool(tools []actool.CoreTool, name string) bool {
	for _, t := range tools {
		if t != nil && t.Name() == name {
			return true
		}
	}
	return false
}

// Install the guarded handler before ToolResolve decorates it with DB defaults.
func guardedDefaultTools() []actool.CoreTool {
	tools := actool.DefaultTools()
	for i, t := range tools {
		if t.Name() == "Bash" {
			tools[i] = toolguard.NewBash()
		}
	}
	return tools
}

// guardPanic turns a panicking tool handler into an ordinary tool error. The
// harness runs each tool on its own goroutine, so a panic inside a handler can't
// be recovered by the caller that started the run — it takes the whole process
// down, and on restart the agent replays the same call and crashes again. Applied
// last, so it covers every tool the agent can reach: domain, SDK, MCP and skill.
func guardPanic(t actool.CoreTool) actool.CoreTool { return &guardedTool{CoreTool: t} }

type guardedTool struct{ actool.CoreTool }

func (g *guardedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[tools] %s panic: %v\n%s", g.Name(), r, debug.Stack())
			res, err = actool.Errorf(fmt.Sprintf("工具 %s 内部错误：%v（本次调用已失败，可换个参数或改用别的工具）", g.Name(), r)), nil
		}
	}()
	return g.CoreTool.Call(ctx, in, tc)
}
