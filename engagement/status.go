package engagement

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// StatusMarker 是注入 planner 的阶段状态段固定前缀。
const StatusMarker = "【作战阶段状态】"

// DefaultStatusMax 是默认字数上限（rune 计，中文一字一算）。
const DefaultStatusMax = 800

// statusTruncSuffix 是截断后追加的标记。
const statusTruncSuffix = "…（已截断）"

// StatusHint 把一次进度推导渲染成给 planner 的一段文字（软引导）。
//
// 只吃 Progress，不碰库、不做 IO：任务数据由调用方汇成 Signals 后经 Derive 推导。
// max<=0 时直接返回 ""——这是防御性兜底，不承担「关闭注入」的语义（关闭由调用方负责）。
func StatusHint(p Progress, max int) string {
	if len(p.Stages) == 0 || max <= 0 {
		return ""
	}
	name := p.ModeName
	if name == "" {
		name = p.Mode
	}
	var b strings.Builder
	b.WriteString(StatusMarker)
	if p.Signals.TaskTerminal && !p.AllDone {
		b.WriteString("\n任务已结束（终态）。")
	}
	b.WriteString("\n")
	if p.AllDone {
		fmt.Fprintf(&b, "模式：%s｜全部阶段已由数据通过（共 %d 阶段）", name, len(p.Stages))
		if p.Signals.TaskTerminal {
			b.WriteString("｜任务已结束")
		}
	} else {
		idx := p.CurrentIndex
		if idx < 0 || idx >= len(p.Stages) {
			idx = 0
		}
		cur := p.Stages[idx]
		fmt.Fprintf(&b, "模式：%s｜当前阶段：第 %d/%d 阶段「%s」", name, idx+1, len(p.Stages), cur.Name)
		if cur.Intent != "" {
			b.WriteString("\n阶段目标：" + cur.Intent)
		}
		if idx > 0 {
			b.WriteString("\n" + previousStageLine(p.Stages[idx-1]))
		}
		manual, data := failingGates(cur)
		if len(manual) > 0 || len(data) > 0 {
			b.WriteString("\n当前阶段未通过的闸门：")
			for _, g := range manual {
				b.WriteString("\n- " + g.Label + "（需人工确认，planner 无自助通道）")
			}
			for _, g := range data {
				line := "- " + g.Label
				if g.Criterion != "" {
					line += "：" + g.Criterion
				}
				b.WriteString("\n" + line)
			}
		}
		b.WriteString("\n" + nextStepLine(manual, data))
	}
	b.WriteString("\n阶段由平台按数据推导，可能滞后，与实测冲突以实测为准。")
	out := b.String()
	if n := utf8.RuneCountInString(out); n > max {
		limit := max - utf8.RuneCountInString(statusTruncSuffix)
		if limit <= 0 {
			return ""
		}
		runes := []rune(out)
		out = strings.TrimRight(string(runes[:limit]), " \t\r\n") + statusTruncSuffix
	}
	return out
}

// previousStageLine 渲染上一阶段的整体结论。默认流程里上一阶段必然 Done（Derive 把当前阶段定在
// 第一个未 Done 的阶段），只有人定的阶段覆盖（WithStage）才可能让上一阶段仍未通过。
func previousStageLine(prev StageState) string {
	if prev.Done || prev.Blocking == 0 {
		return fmt.Sprintf("上一阶段「%s」：已通过", prev.Name)
	}
	reasons := make([]string, 0, len(prev.Gates))
	for _, g := range prev.Gates {
		if g.Kind == "approval" || g.Passed {
			continue
		}
		reason := g.Label
		if g.Criterion != "" {
			reason += "：" + g.Criterion
		}
		reasons = append(reasons, reason)
	}
	if len(reasons) == 0 {
		return fmt.Sprintf("上一阶段「%s」：未通过", prev.Name)
	}
	return fmt.Sprintf("上一阶段「%s」：未通过，原因：%s", prev.Name, strings.Join(reasons, "；"))
}

// failingGates 把当前阶段未通过的阻塞闸门分成两类：人工专属（manual 且没有数据条件）与有数据条件的。
// 审批类不算阻塞（Derive 的口径一致），不渲染。
func failingGates(st StageState) (manual, data []GateState) {
	for _, g := range st.Gates {
		if g.Kind == "approval" || g.Passed {
			continue
		}
		if g.Manual && g.When == "" {
			manual = append(manual, g)
			continue
		}
		data = append(data, g)
	}
	return manual, data
}

// nextStepLine 给下一步建议：人工专属闸门 planner 触发不了，只让它去把证据造出来、别空转等。
//
// 点名的工具必须是 planner 工具表里确实有的：PlannerTools（agent/tools.go）只有 add_intent 与
// prove_goal 这两个能推进证据的，record_fact 只发给 worker / mainagent（agent/tools_insert.go），
// planner 调它只会拿到 unknown tool。同理文案不能带任何模式专属的举例——StatusHint 对 7 个内置
// 模式通用，manual-only 闸门在 redteam / ctf / crowdtest 里都有（见 engagement/modes/*.yaml）。
func nextStepLine(manual, data []GateState) string {
	if len(manual) > 0 {
		labels := make([]string, 0, len(manual))
		for _, g := range manual {
			labels = append(labels, "「"+g.Label+"」")
		}
		return "下一步建议：用 add_intent 把" + strings.Join(labels, "、") + "需要的证据派成具体验证动作交给 worker 去产生，" +
			"确认目标已达成时用 prove_goal 标记；这些闸门由平台操作者确认，planner 不要空转等它自动通过，" +
			"继续推进当前阶段可自助的部分。"
	}
	if len(data) > 0 {
		return "下一步建议：推进当前阶段，补齐上述闸门。"
	}
	return "下一步建议：推进当前阶段。"
}
