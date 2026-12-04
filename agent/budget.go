package agent

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// 预算网关（阶段 4.3）：token 与调用数两项限额，到 80% 提醒一次、到 100% 结算。任务级的账本与结算在
// server/engine_budget.go；这里是一次 worker run 的账本（IntentBudget）和把它挂进钩子链的 budgetHooks。
//
// token = 输入 + 输出。输入里已经含缓存命中（SDK 的三家 provider 都这么记），不再加一次。
// 时长不在预算里：任务级是 tasks.timeout_seconds，意图级是 agent 的 run_seconds，各走各的。

// Budget 是一层预算的上限；0 = 这个维度不限。
type Budget struct{ Tokens, Calls int64 }

// Spend 是一层已经花掉的量。
type Spend struct{ Tokens, Calls int64 }

// SpendOf 把一次调用的用量换成花销（任务账本与意图账本共用这一个口径）。
func SpendOf(u llm.Usage) Spend {
	return Spend{Tokens: int64(u.InputTokens) + int64(u.OutputTokens), Calls: 1}
}

// budgetWarnPercent 是提醒线（百分比）。
const budgetWarnPercent = 80

// Level 是花销相对上限的位置。
type Level int

const (
	LevelOK        Level = iota // 有限额的维度都不到提醒线
	LevelWarn                   // 任一维度到了提醒线
	LevelExhausted              // 任一维度用尽
)

// Level 按有限额的维度判：任一维度用尽就是用尽，否则任一维度到提醒线就是提醒；没设限额的维度不参与。
// 比较用乘法（已用 × 100 对 上限 × 线），全程整数。
func (b Budget) Level(s Spend) Level {
	level := LevelOK
	for _, d := range [][2]int64{{b.Tokens, s.Tokens}, {b.Calls, s.Calls}} {
		limit, spent := d[0], d[1]
		if limit <= 0 {
			continue
		}
		if spent >= limit {
			return LevelExhausted
		}
		if spent*100 >= limit*budgetWarnPercent {
			level = LevelWarn
		}
	}
	return level
}

// percentText 把有限额的维度写成「token 83%、调用 90%」，给模型看的提醒里用。向下取整，花了就是 1% 起。
func (b Budget) percentText(s Spend) string {
	parts := make([]string, 0, 2)
	for _, d := range []struct {
		name         string
		limit, spent int64
	}{{"token", b.Tokens, s.Tokens}, {"调用", b.Calls, s.Calls}} {
		if d.limit <= 0 {
			continue
		}
		pct := max(d.spent*100/d.limit, 1)
		parts = append(parts, fmt.Sprintf("%s %d%%", d.name, pct))
	}
	return strings.Join(parts, "、")
}

// IntentBudget 是一次 worker run 的预算账本：自身两个维度的花销，加上「任务级是否已用尽」。
type IntentBudget struct {
	Limits   Budget
	taskDone func() bool // 任务账本已用尽（引擎提供）；nil = 没有任务级预算

	tokens atomic.Int64
	calls  atomic.Int64
	warned atomic.Bool // 提醒已经带给过模型
}

func NewIntentBudget(limits Budget, taskDone func() bool) *IntentBudget {
	return &IntentBudget{Limits: limits, taskDone: taskDone}
}

// Record 是这次 run 的用量出口（经 ctx 挂到 llmrec 上），每次计量调用记一笔。
func (b *IntentBudget) Record(u llm.Usage) {
	s := SpendOf(u)
	b.tokens.Add(s.Tokens)
	b.calls.Add(s.Calls)
}

func (b *IntentBudget) Spent() Spend {
	return Spend{Tokens: b.tokens.Load(), Calls: b.calls.Load()}
}

// Exhausted：自身用尽，或任务级已用尽——之后探测类调用一律拦，直到 run 结束。
func (b *IntentBudget) Exhausted() bool {
	return b.SelfExhausted() || (b.taskDone != nil && b.taskDone())
}

// SelfExhausted 只有自身用尽才算——run 因此收场时，意图记 exhausted 而不是 done。
func (b *IntentBudget) SelfExhausted() bool {
	return b.Limits.Level(b.Spent()) == LevelExhausted
}

// crossWarn 在花销刚过提醒线时返回 true；只返回一次。
func (b *IntentBudget) crossWarn() bool {
	if b.Limits.Level(b.Spent()) != LevelWarn {
		return false
	}
	return !b.warned.Swap(true)
}

const (
	budgetWarnTitle   = "【预算提醒】"
	budgetIntentTitle = "【意图预算用尽】"
	budgetTaskTitle   = "【任务预算用尽】"
)

const budgetWriteBackHint = "（资产用 insert_assets、结论用 record_fact、确认的漏洞用 report_finding、" +
	"凭据与重要线索用 record_intelligence）"

// budgetWarnMessage 是刚过提醒线时、借一次拦截带给模型的提醒。
func budgetWarnMessage(b *IntentBudget) string {
	return fmt.Sprintf(budgetWarnTitle+"本意图已用 8 成以上预算（%s）。本次工具调用没有执行。"+
		"请停止扩大探索范围：把已经拿到的结论写回%s，尽快收尾。", b.Limits.percentText(b.Spent()), budgetWriteBackHint)
}

// budgetIntentMessage 是这条意图自己的预算用尽之后，每次拦截都回传的话。
const budgetIntentMessage = budgetIntentTitle + "本意图的预算已用完，本次工具调用没有执行，之后的探测类调用也不会执行。" +
	"请立即把已经确认的结果写回" + budgetWriteBackHint + "，然后用一句话总结结束本轮；没做完的部分留待规划者另派。"

// budgetTaskMessage 是整个任务的预算用尽之后，每次拦截都回传的话。
const budgetTaskMessage = budgetTaskTitle + "整个任务的预算已用完，任务即将收尾。本次工具调用没有执行，之后的探测类调用也不会执行。" +
	"请立即把已经确认的结果写回" + budgetWriteBackHint + "，然后用一句话总结结束本轮。"

// plannerBudgetWrapupDefault 是预算结算的终局那一轮给规划者的操作指令（与任务超时那套词并列，不提「超时」）。
const plannerBudgetWrapupDefault = "**整个任务的预算已用完（token 或调用数到达上限），即将结束**（不是本轮，是整个任务终止）。" +
	"请基于当前【全部】事实与发现，做最后一次目标判定：对已被证据证明达成的目标调 prove_goal 标记 met（别漏判）。" +
	"**不要再生成任何新意图**（此时派意图也不会再被执行）。判定完即收束，无需输出总结文本。"

// budgetHooks 把 IntentBudget 挂在钩子链上。inner（空转止损 → 规划者纠偏 → guard）先走、说了算；
// 写回类工具从不被这一层拦——worker 攒着的成果正要落库。
type budgetHooks struct {
	inner          harness.HookRunner
	budget         *IntentBudget
	onTrip         func(title string) // 「因预算拦下」第一次发生时调（落活动 / 日志用）
	exhaustedNoted atomic.Bool
}

func newBudgetHooks(inner harness.HookRunner, b *IntentBudget, onTrip func(title string)) *budgetHooks {
	return &budgetHooks{inner: inner, budget: b, onTrip: onTrip}
}

// PreToolUse：用尽 → 拦（任务用尽与意图用尽的话不同）；刚过提醒线 → 只拦这一次，把提醒带给模型。
func (h *budgetHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	var block bool
	var msg string
	var updated []byte
	if h.inner != nil {
		block, msg, updated = h.inner.PreToolUse(ctx, name, input)
	}
	if block || idleStopWriteTools[name] {
		return block, msg, updated
	}
	if h.budget.Exhausted() {
		title, message := budgetTaskTitle, budgetTaskMessage
		if h.budget.SelfExhausted() {
			title, message = budgetIntentTitle, budgetIntentMessage
		}
		if !h.exhaustedNoted.Swap(true) {
			h.notify(title)
		}
		return true, message, nil
	}
	if h.budget.crossWarn() {
		h.notify(budgetWarnTitle)
		return true, budgetWarnMessage(h.budget), nil
	}
	return false, "", updated
}

func (h *budgetHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h *budgetHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}

func (h *budgetHooks) notify(title string) {
	if h.onTrip != nil {
		h.onTrip(title)
	}
}

// tripSummary 是「因预算拦下」时留给人看的一句话（活动 / 日志）：标题加上当时的用量。
func (b *IntentBudget) tripSummary(title string) string {
	spent := "本意图已用 " + b.Limits.percentText(b.Spent())
	switch title {
	case budgetWarnTitle:
		return title + spent + "，拦下一次工具调用，提醒模型收尾"
	case budgetIntentTitle:
		return title + spent + "，之后的探测类工具调用都被拦住"
	default:
		return title + "整个任务的预算已用完，之后的探测类工具调用都被拦住"
	}
}

type intentBudgetKey struct{}
type plannerBudgetKey struct{}

// WithIntentBudget 把这次 run 的预算账本挂到 ctx 上，Worker.execute 据此装上 budgetHooks。
func WithIntentBudget(ctx context.Context, b *IntentBudget) context.Context {
	return context.WithValue(ctx, intentBudgetKey{}, b)
}

func intentBudgetFrom(ctx context.Context) *IntentBudget {
	b, _ := ctx.Value(intentBudgetKey{}).(*IntentBudget)
	return b
}

// WithPlannerBudgetLine：引擎把「任务预算还剩多少」的一行字经 ctx 带给规划者，Plan 追加在本轮输入末尾。
// 空白等于没带。
func WithPlannerBudgetLine(ctx context.Context, line string) context.Context {
	if strings.TrimSpace(line) == "" {
		return ctx
	}
	return context.WithValue(ctx, plannerBudgetKey{}, line)
}

func plannerBudgetLine(ctx context.Context) string {
	line, _ := ctx.Value(plannerBudgetKey{}).(string)
	return line
}
