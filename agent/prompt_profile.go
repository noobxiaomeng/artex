package agent

import (
	"context"
	"strings"

	"github.com/Autumn-27/artex/taskprofile"
)

// 本文件是「提示词按档变体 + 代码固定尾」的唯一实现，agent/prompt.go 一个字节不动：
// renderSystem 仍是「DB 正文 → 代码默认 → opsec 尾」的原路径，本文件只在外层按档拼装。
//
// 拼接顺序固定：DB 正文（或变体正文）→ opsec 块 → PromptTail → StanceTail → SwitchNotice。
// opsec 压在档位尾块之前（prompt.go 里它的定位是「仅次于授权范围和任务操作约束」），
// 档位尾块不是授权范围，不能插到它前面。

// renderSystemWith 渲染 agentKey 的系统提示。三种情况与 renderSystem 逐字节等价：
// ctx 没挂 Runtime、Runtime.Key 为空、通用档且四个字段全空——三者都落在同一条自然
// 路径上（第一个 return 或变体/尾块都跳过），不为 general 加特判：那会让它以后加字段
// 时静默丢掉新行为。
func renderSystemWith(ctx context.Context, agentKey, def string, vars any) string {
	pr := promptRuntimeFor(ctx)
	if pr == nil || pr.Key == "" {
		return renderSystem(agentKey, def, vars)
	}
	body := renderSystem(agentKey, def, vars)
	if pr.Variant != "" && PromptOverride != nil {
		if t, ok := PromptOverride(agentKey + "." + pr.Variant); ok && t != "" {
			// 变体正文同样必须带 opsec 尾：照抄 panda0x123 的 renderSystemVariant
			// （命中即裸 return）会把代码固定尾一起丢掉。
			if out, err := renderTmpl(t, vars); err == nil {
				body = out + opsecSuffix()
			}
		}
	}
	if tail := strings.Join(nonEmpty(pr.PromptTail, pr.StanceTail, pr.SwitchNotice), "\n\n"); tail != "" {
		body += "\n\n" + tail
	}
	return body
}

// promptRuntimeFor 是 taskprofile.RuntimeFrom 的薄包装，给调用点一个本包的读法。
func promptRuntimeFor(ctx context.Context) *taskprofile.Runtime {
	return taskprofile.RuntimeFrom(ctx)
}

// opsecSuffix 返回代码固定尾（含前导空行）或空串。与 renderSystem 里内联的三处判定
// 重复是有意的：prompt.go 不能改，两条路径的一致性由
// TestRenderSystemWithVariantEqualsOverridePath 钉住，防漂移。
func opsecSuffix() string {
	if OpsecEnabled != nil && OpsecEnabled() {
		return "\n\n" + opsecPromptBlock
	}
	return ""
}

// nonEmpty 丢掉空串项，保留顺序——拼接时不给空字段留多余空行。
func nonEmpty(items ...string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

// systemDefault 返回 agentKey 的内置默认系统提示模板：普通 worker 用 workerDefaultTmpl，专职 agent
// （dedicatedPromptDefaults）各有各的——库里没有它的正文时不能落回 worker 的模板。
func systemDefault(agentKey string) string {
	if d, ok := dedicatedPromptDefaults[agentKey]; ok {
		return d
	}
	return workerDefaultTmpl
}
