package agent

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// worker 级空转止损：一次 run 里连续若干次工具执行没有任何写回时，先拦住探测类工具、让模型把已经
// 确认的写回，再放它收场。判据是写回增量（WriteCounts），不是时长——一个每轮都在写回新资产的
// worker 跑多久都不该被打断，被打断的只有空转。
//
// 主挂点是工具调用前（PreToolUse）：Stop 钩子只在「模型这一轮没调工具」时才被 harness 调，一个
// 每轮都在调工具的空转 worker 永远走不到它。Stop 上另挂一层，覆盖「模型自己停手」的情形。
//
// 与 guard / 规划者纠偏的关系：它们永远先走、说了算；这一层只在它们放行之后才判，写回类工具从不拦。

// IdleStopConfig 是空转止损的参数。Rounds 是连续多少次工具执行没有写回就收场（<=0 = 关）；
// StartGrace 是起跑宽限——本 run 开始后这么久之内不判（开头几轮常在做准备，不写回是正常的）。
type IdleStopConfig struct {
	Rounds     int
	StartGrace time.Duration
}

// IdleStopConfigFn 读当前的参数；server 接上，没接线 = 关。每次 run 读一次，改设置对下一次 run 生效。
var IdleStopConfigFn func() IdleStopConfig

// WriteBackNoted 在一次写回真正写下之后被调（带上任务号）；server 接到任务级的空转计时上，没接线 = 不通知。
var WriteBackNoted func(taskID int64)

func idleStopConfig() IdleStopConfig {
	if IdleStopConfigFn == nil {
		return IdleStopConfig{}
	}
	return IdleStopConfigFn()
}

// idleStopWriteTools 是写回类工具：它们是结束动作，绝不能被这一层拦——worker 攒着的成果正要落库。
var idleStopWriteTools = map[string]bool{
	"record_fact":         true,
	"insert_assets":       true,
	"report_finding":      true,
	"record_intelligence": true,
}

const idleStopTitle = "【空转止损】"

func idleStopReason(rounds int) string {
	return fmt.Sprintf("连续 %d 次工具调用没有任何写回", rounds)
}

// idleStopMessage 是拦下工具调用时回传给模型的说明。第一次告诉它往哪写回、写回之后还能不能继续；
// 之后的措辞收紧：写回之前不会再执行探测类工具。
func idleStopMessage(first bool, rounds int) string {
	if first {
		return fmt.Sprintf(idleStopTitle+"本意图已%s（事实 / 资产 / 漏洞 / 情报）。本次工具调用没有执行。"+
			"请先停一下探测，把已经确认的结果写回：资产用 insert_assets、结论用 record_fact、"+
			"确认的漏洞用 report_finding、凭据与重要线索用 record_intelligence。"+
			"写回之后如果仍有明确的下一步，可以继续；如果这个方向已经探不到新东西，"+
			"就用一句话纯文本总结你探到了什么、卡在哪里，结束本轮。"+
			"不要为了「有产出」把没验证的猜测写成事实。", idleStopReason(rounds))
	}
	return fmt.Sprintf(idleStopTitle+"已经提示过：本意图已%s。写回之前不会再执行探测类工具（本次调用没有执行）。"+
		"请把已经确认的结果写回；确实没有可写回的，就用一句话纯文本总结后结束本轮。", idleStopReason(rounds))
}

// idleStopWrapUp 是模型自己停手时注入的那一条：先把探到但没写回的收好，再总结。
func idleStopWrapUp(rounds int) string {
	return fmt.Sprintf(idleStopTitle+"你正要结束本轮，但本意图已%s。请先把已经确认的结果写回"+
		"（资产用 insert_assets、结论用 record_fact、确认的漏洞用 report_finding、凭据与重要线索用 record_intelligence），"+
		"再用一句话总结收尾；确实没有任何可写回的，直接给出总结即可。不要为了「有产出」把没验证的猜测写成事实。",
		idleStopReason(rounds))
}

// idleStopper 在一次 run 里跟踪「连续没有写回的工具执行次数」。字段由 mu 保护：harness 会并发执行
// 同一回合一组里的工具，前置 / 后置钩子会交错调到这里。
type idleStopper struct {
	writes func() WriteCounts
	cfg    IdleStopConfig
	start  time.Time

	mu     sync.Mutex
	last   int  // 上次看到的写回总量
	rounds int  // 连续没有写回的工具执行次数
	nudged bool // 这一段空转里已经提示过
}

// observe 记一次工具执行：连续无写回次数 +1。写回工具没写成的也算一次没产出。有没有新写回不在这里
// 看——判定（trip）的时候才对着写回总量核一次并清零，那一次就够；两处都清只是重复。
func (s *idleStopper) observe() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rounds++
}

// trip 若此刻空转到该收场了，记一次提示并返回 idle 与 first（是不是这一段空转里的第一次提示）。
// 只看不推进：前置钩子在每次工具调用前都会被调，它若也推进，一次执行就会被数两次。
func (s *idleStopper) trip() (idle bool, first bool, rounds int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refreshLocked() {
		return false, false, 0
	}
	if s.cfg.Rounds <= 0 || s.rounds < s.cfg.Rounds || time.Since(s.start) < s.cfg.StartGrace {
		return false, false, s.rounds
	}
	first = !s.nudged
	s.nudged = true
	return true, first, s.rounds
}

// refreshLocked 在写回总量比上次看到的多时清零（这一段是产出的），返回是否发生了清零。
func (s *idleStopper) refreshLocked() bool {
	total := 0
	if s.writes != nil {
		total = s.writes().Total()
	}
	if total <= s.last {
		return false
	}
	s.last, s.rounds, s.nudged = total, 0, false
	return true
}

// idleStopHooks 把 idleStopper 挂在 hook 链的最外层。
type idleStopHooks struct {
	inner  harness.HookRunner // guard / 规划者纠偏；可以为 nil
	stop   *idleStopper
	onTrip func(reason string) // 每一段空转第一次提示时调一次（落活动 / 日志用）
}

func newIdleStopHooks(
	inner harness.HookRunner,
	writes func() WriteCounts,
	cfg IdleStopConfig,
	onTrip func(reason string),
) *idleStopHooks {
	return &idleStopHooks{
		inner:  inner,
		stop:   &idleStopper{writes: writes, cfg: cfg, start: time.Now()},
		onTrip: onTrip,
	}
}

// PreToolUse 是主挂点：inner 放行之后才判；写回类工具从不被这一层拦。
func (h *idleStopHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	var block bool
	var msg string
	var updated []byte
	if h.inner != nil {
		block, msg, updated = h.inner.PreToolUse(ctx, name, input)
	}
	if block || idleStopWriteTools[name] {
		return block, msg, updated
	}
	idle, first, rounds := h.stop.trip()
	if !idle {
		return false, "", updated
	}
	h.notify(first, rounds)
	return true, idleStopMessage(first, rounds), nil
}

func (h *idleStopHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
	h.stop.observe()
}

// Stop：inner 要硬停或要注入自己的续跑消息，就尊重它。否则——空转且没提示过，推一次「收尾前先写回」
// （模型可能正拿着探到但没写回的东西，直接放行就全丢了）；提示过就放行收场。
func (h *idleStopHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var prevent bool
	var blocking []string
	var msg string
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	if prevent || len(blocking) > 0 {
		return prevent, blocking, msg
	}
	idle, first, rounds := h.stop.trip()
	if !idle {
		return false, nil, ""
	}
	h.notify(first, rounds)
	if !first {
		return false, nil, ""
	}
	return false, []string{idleStopWrapUp(rounds)}, ""
}

func (h *idleStopHooks) notify(first bool, rounds int) {
	if first && h.onTrip != nil {
		h.onTrip(idleStopReason(rounds))
	}
}
