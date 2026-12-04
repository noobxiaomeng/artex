package agent

import (
	"context"
	"slices"

	"github.com/Autumn-27/artex/taskprofile"
	actool "github.com/Autumn-27/norma/tool"
)

// 本文件是「工具 / 技能 / MCP 三个入口按档过滤」的唯一实现。三条铁律：
//
//  1. nil / Key == "" 一律空操作。绝不 fail-closed：未挂档位的老任务原本全量连通的技能
//     与 MCP 会被当场清空。空操作分支返回入参同一个 slice（不复制、不重排、不剔 nil）。
//  2. 过滤只删不改：不新增、不重排、不改任何工具的 Description/Schema。禁用表为空的档
//     （general / src）走原样返回分支，产物与改前逐字节等价。
//  3. DisabledSkills 匹配 skill 目录名（server/assembly.go 的可见性键是 filepath.Base(s.Dir)），
//     DisabledMCP 匹配 MCP 服务器名，DisabledTools 匹配工具名。三者都是精确匹配。
//
// 过滤必须发生在 ToolResolve 之后：ToolResolve 会注入领域工具与 5 个 shell_*，在它之前
// 过滤等于对注入的工具完全不设防。详见两处调用点的注释。

// profileFilterActive 是四个纯函数的共同空操作判据：未挂 Runtime 或没有档位 key 时
// 一律空操作。nil 判断必须在这里先做——把禁用表长度当实参传会直接解引用 nil。
func profileFilterActive(pr *taskprofile.Runtime) bool {
	return pr != nil && pr.Key != ""
}

// FilterToolsByProfile 按档剔除被禁工具。名字精确匹配，保序，顺带跳过 nil 元素。
// 空操作时原样返回入参（含 nil 元素）——下游 resolveVisibleTools 与 finalizeTools 本来
// 就会 withoutNilTools，保持单点职责。
func FilterToolsByProfile(pr *taskprofile.Runtime, tools []actool.CoreTool) []actool.CoreTool {
	if !profileFilterActive(pr) || len(pr.DisabledTools) == 0 {
		return tools
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if t == nil {
			continue
		}
		if slices.Contains(pr.DisabledTools, t.Name()) {
			continue
		}
		out = append(out, t)
	}
	return out
}

// FilterSkillNamesByProfile 按档剔除被禁技能。入参是 skill 目录名，不是 skill 的显示名。
// 空操作保持 nil 与空切片的区别（调用方据此判「没配可见技能」）。
func FilterSkillNamesByProfile(pr *taskprofile.Runtime, names []string) []string {
	if !profileFilterActive(pr) || len(pr.DisabledSkills) == 0 {
		return names
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		if slices.Contains(pr.DisabledSkills, n) {
			continue
		}
		out = append(out, n)
	}
	return out
}

// MCPNameAllowed 报告该 MCP 服务器名是否允许连接。被禁的服务器根本不该被 spawn。
func MCPNameAllowed(pr *taskprofile.Runtime, name string) bool {
	if !profileFilterActive(pr) || len(pr.DisabledMCP) == 0 {
		return true
	}
	return !slices.Contains(pr.DisabledMCP, name)
}

// AllowsTool 报告单个工具名是否允许。MCP 工具名、领域工具、shell_* 与 SDK 会话层工具
// （WebFetch / web_search / deepseek_*）都用它逐个判——批次语义在调用方循环里天然成立。
func AllowsTool(pr *taskprofile.Runtime, name string) bool {
	if !profileFilterActive(pr) || len(pr.DisabledTools) == 0 {
		return true
	}
	return !slices.Contains(pr.DisabledTools, name)
}

// sessionNetTools 是四处 agentcore.Options 会话构造共享的联网工具决策：
// WebFetch / web_search 是两个开关，deepseek_search 与 deepseek_fetch 分别判断
// （deepSeekTools 一次返回两个工具，单条件会让只禁一个时两个都留）。
type sessionNetTools struct {
	AllowWebFetch  bool
	AllowWebSearch bool
	DeepSeek       []actool.CoreTool
}

// sessionNetToolsFor 从 ctx 上的档位 Runtime 算出本会话的联网工具。未挂 Runtime 时
// 全部放行，与改前逐字节一致。
func sessionNetToolsFor(ctx context.Context, ws WebSearchOpts) sessionNetTools {
	pr := taskprofile.RuntimeFrom(ctx)
	out := sessionNetTools{
		AllowWebFetch:  AllowsTool(pr, "WebFetch"),
		AllowWebSearch: AllowsTool(pr, "web_search"),
	}
	for _, t := range deepSeekTools(ws) {
		if AllowsTool(pr, t.Name()) {
			out.DeepSeek = append(out.DeepSeek, t)
		}
	}
	return out
}
