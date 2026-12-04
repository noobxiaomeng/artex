package agent

import (
	"context"
	"fmt"
	"strings"
)

type plannerIdleKey struct{}

// WithPlannerEmptyStreak 把「规划者已连续 streak 轮没有状态变化」带给下一轮 Plan；streak <= 0 = 不带。
func WithPlannerEmptyStreak(ctx context.Context, streak int64) context.Context {
	if streak <= 0 {
		return ctx
	}
	return context.WithValue(ctx, plannerIdleKey{}, streak)
}

func plannerEmptyStreak(ctx context.Context) int64 {
	v, _ := ctx.Value(plannerIdleKey{}).(int64)
	return v
}

const plannerEmptyMarker = "【空转升级"

// plannerEmptyDirective 是连续空轮后追加到本轮输入末尾的硬指令：常态提示里已经有「目标未达成就要
// 另开或续派」，但模型仍会只读图 / 只思考就结束一轮，frontier 一直空着，所以这里改成明确的二选一。
//
// hasConclude 说明本轮工具表里有没有 conclude_no_high_impact——它只在「只做中高危」开着时存在，
// 没有它就不能让模型去调。
func plannerEmptyDirective(streak int64, hasConclude bool) string {
	if streak <= 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s · 连续 %d 轮无状态变化】你已经连续 %d 轮既没有派意图，也没有判定目标。", plannerEmptyMarker, streak, streak)
	b.WriteString("本轮只有下面几条合法出路，必须选一条执行：")
	b.WriteString("(a) 调用 add_intent 派出一条有信息增益的新方向；")
	if hasConclude {
		b.WriteString("(b) 调用 conclude_no_high_impact 说明范围内已无中高危可行方向；")
	} else {
		b.WriteString("(b) 记录剩余缺口与重新打开验证所需的条件，然后结束本轮；")
	}
	b.WriteString("(c) 目标其实已经达成，用 prove_goal 逐个标记（证据不足会被拒绝）。")
	b.WriteString("不要再输出纯思考，也不要只调只读工具。")
	return b.String()
}
