package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// 空转止损（阶段 4.2）：以「写回增量」为判据，三层各管各的。
//   - worker 级（agent/idlestop.go）：一次 run 里连续若干次工具执行没有写回，先拦住探测类工具让模型写回，再收场。
//   - planner 级（本文件）：连续若干轮规划没有改变状态，下一轮输入带硬指令。
//   - 任务级（本文件）：自上次写回起连续多久没有任何写回，走收尾时序。
//
// 与 1.4 的「无成果止损」互补：那个只在跑满时长时数一次达标漏洞，管不到「先出一个漏洞再空转」和
// 「一直记事实不出漏洞」，更管不到单条意图里的死循环。
const (
	settingIdleStopRounds  = "idle_stop_rounds"  // worker 连续多少次工具执行没写回就收场，0 = 关
	settingIdleStopSeconds = "idle_stop_seconds" // 任务连续多少秒没写回就自动收尾，0 = 关
)

const (
	defaultIdleStopRounds = 5
	maxIdleStopRounds     = 100
	// idleStopStartGrace 是 worker 一次 run 的起跑宽限：开头几轮常在做准备（读事实、拉目标信息），
	// 不写回是正常的。
	idleStopStartGrace = 5 * time.Minute

	defaultIdleStopSeconds = 3 * 60 * 60
	minIdleStopSeconds     = 5 * 60
	maxIdleStopSeconds     = 10 * 365 * 24 * 3600

	// plannerEmptyEscalateAt 是规划者连续多少轮没有状态变化后，本轮输入带硬指令。
	plannerEmptyEscalateAt = 2

	// 盖章节流：阈值是小时级，计时起点晚几十秒无关紧要；但故障期间每个意图、每轮规划都会失败，
	// 一次 insert_assets 批量里每个资产都会通知，逐个去 UPDATE 任务行没有意义。
	idleWriteStampThrottle = 30 * time.Second
	idleFailStampThrottle  = 60 * time.Second
)

// idleStopRoundsSetting 读 worker 级空转止损的轮数。读不出来或不是整数 → 默认值；负数 → 关。
func idleStopRoundsSetting(pg *db.DB) int {
	value, ok, err := pg.GetSetting(settingIdleStopRounds)
	if err != nil || !ok {
		return defaultIdleStopRounds
	}
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return defaultIdleStopRounds
	}
	return min(max(n, 0), maxIdleStopRounds)
}

// idleStopConfig 把设置读成 agent 的参数；起跑宽限是固定值，不设旋钮。
func idleStopConfig(pg *db.DB) agent.IdleStopConfig {
	return agent.IdleStopConfig{Rounds: idleStopRoundsSetting(pg), StartGrace: idleStopStartGrace}
}

// idleStopSecondsSetting 读任务级空转止损的时长（秒）。读不出来或不是整数 → 默认值；0 → 关；
// 其余夹到 [300 秒, 10 年]（再大换算成 time.Duration 会溢出成负数）。
func idleStopSecondsSetting(pg *db.DB) int {
	value, ok, err := pg.GetSetting(settingIdleStopSeconds)
	if err != nil || !ok {
		return defaultIdleStopSeconds
	}
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return defaultIdleStopSeconds
	}
	if n <= 0 {
		return 0
	}
	return min(max(n, minIdleStopSeconds), maxIdleStopSeconds)
}

// ---- worker 级的接线 ----

// wireWriteBackClock 把 agent 的「任务刚有写回」接到任务行的计时起点上（tasks.idle_since）。没有任务
// 上下文的 ToolSet（任务号 0）不落库。
func wireWriteBackClock(pg *db.DB) {
	var stamps sync.Map // taskID -> int64 unix，上一次因写回盖的时刻（节流用）
	agent.WriteBackNoted = func(taskID int64) {
		if taskID <= 0 {
			return
		}
		stampIdleSince(&stamps, idleWriteStampThrottle, pg, taskID)
	}
}

// ---- planner 级：连续空轮 ----

// plannerStateChangeTools 是规划者「改变了状态」的工具：派意图、判目标、收束、改目标 / 约束、给提示、
// 停掉或纠偏在跑的意图。只读图、看轨迹、写事实都不算——一轮只调这些，frontier 不会变。
var plannerStateChangeTools = map[string]bool{
	"add_intent":              true,
	"prove_goal":              true,
	"goal_met":                true,
	"conclude_no_high_impact": true,
	"set_goals":               true,
	"set_constraints":         true,
	"add_hint":                true,
	"add_task_hint":           true,
	"kill_work":               true,
	"steer_work":              true,
}

func isPlannerStateChange(tool string) bool { return plannerStateChangeTools[tool] }

// planner 级的「连续空轮」计数是进程内的：重启清零只是晚两轮出指令，不烧钱，不值得为它落库。

func (e *Engine) plannerEmptyCounter(taskID string) *int64 {
	v, _ := e.plannerEmpty.LoadOrStore(taskID, new(int64))
	return v.(*int64)
}

// notePlannerRound 记一轮规划的结果：有状态变化（或本轮判定目标达成）清零，否则累加。返回记完之后的连续空轮数。
func (e *Engine) notePlannerRound(taskID string, productive bool) int64 {
	counter := e.plannerEmptyCounter(taskID)
	if productive {
		atomic.StoreInt64(counter, 0)
		return 0
	}
	return atomic.AddInt64(counter, 1)
}

func (e *Engine) plannerEmptyRounds(taskID string) int64 {
	v, ok := e.plannerEmpty.Load(taskID)
	if !ok {
		return 0
	}
	return atomic.LoadInt64(v.(*int64))
}

// clearPlannerEmpty 把连续空轮计数清掉（人工动了任务：续跑之后，不该带着旧账出硬指令）。
func (e *Engine) clearPlannerEmpty(taskID string) { e.plannerEmpty.Delete(taskID) }

// ---- 任务级：写回时钟落库 + 空转判定 ----

// idleStampTimeout 是一次计时起点盖章的上限。盖章同步走在写回工具的执行路径上（noteWrite →
// WriteBackNoted → stampIdleSince），库卡住时不能把工具的结果一起拖住：超时了就不盖，计时起点
// 原样留着，下一次活动再试（节流表里那一条也会撤掉）。
var idleStampTimeout = 5 * time.Second

// stampIdleSince 在节流窗口之外时把任务的计时起点盖成现在。clocks 记各任务上一次盖的时刻；落库失败
// （含超时）就把那一条撤掉，下一次活动立刻再试。
func stampIdleSince(clocks *sync.Map, throttle time.Duration, pg *db.DB, taskID int64) {
	now := time.Now().Unix()
	if v, ok := clocks.Load(taskID); ok && time.Since(time.Unix(v.(int64), 0)) < throttle {
		return
	}
	clocks.Store(taskID, now)
	ctx, cancel := context.WithTimeout(context.Background(), idleStampTimeout)
	defer cancel()
	if err := pg.StampTaskIdleSince(ctx, taskID); err != nil {
		log.Printf("[idle-stop] task %d 空转计时起点落库失败: %v", taskID, err)
		clocks.Delete(taskID)
	}
}

// noteTaskLLMFailure 记一次模型调用失败。它也算活动：计时起点盖成现在——「想不了」不等于「没想法」，
// 模型故障期间不该把任务判成空转收走。
func (e *Engine) noteTaskLLMFailure(taskID string) {
	if e == nil || e.m == nil || e.m.pg == nil {
		return
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return
	}
	stampIdleSince(&e.idleFailStamps, idleFailStampThrottle, e.m.pg, id)
}

// resetIdleClock 是人的动作（续跑、人工直投意图）：计时从头来，不节流。暂停了多久都不该算空转。
func (e *Engine) resetIdleClock(taskID string) {
	if e == nil || e.m == nil || e.m.pg == nil {
		return
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), idleStampTimeout)
	defer cancel()
	if err := e.m.pg.StampTaskIdleSince(ctx, id); err != nil {
		log.Printf("[idle-stop] task %s 空转计时起点落库失败: %v", taskID, err)
	}
}

// claimIdleSettle 是每轮规划开头的一次任务级空转判定（心跳轮也判，放在不调模型就能查的位置）。
// 返回 true = 本轮规划不再进行。
//
// 判定与收尾是分开的：这里只把 stop_reason 落成 idle、留一条活动，收尾时序交给协调器协程。规划轮
// 自己占着「在跑计数」，而收尾的第一步就是等在跑的清空——在规划轮里同步收尾等于自己等自己。
func (e *Engine) claimIdleSettle(ctx context.Context, t *Task) bool {
	seconds := idleStopSecondsSetting(e.m.pg)
	if seconds <= 0 {
		return false
	}
	// 内存里的状态闸与库里的判定条件对齐：刚点了暂停 / 正在删除、收尾中或已是终态的任务不动。
	// 这些状态下库里可能还没来得及落盘（暂停是先装内存屏障再落库的）。
	state := t.lifecycleSnapshot()
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) || isTerminalStatus(state.Status) {
		return false
	}
	if state.StopReason == db.StopReasonIdle {
		// 上次判定该停、收尾没做完（多半是重启打断）：协调器把它做完。
		e.startDeadlineCoordinator(ctx, t)
		return true
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return false
	}
	claim, err := e.m.pg.ClaimIdleSettle(ctx, id, int64(seconds))
	if err != nil {
		log.Printf("[idle-stop] task %s 空转判定失败: %v", t.ID, err)
		return false
	}
	if !claim.Won {
		return false
	}
	t.updateLifecycle(func(s *taskLifecycleState) { s.StopReason = db.StopReasonIdle })
	idle := time.Since(claim.Since)
	summary := fmt.Sprintf("空转止损：自 %s 起已连续 %s 没有任何写回（事实 / 资产 / 漏洞 / 情报），任务自动收尾",
		claim.Since.Local().Format("15:04"), idleDurationText(idle))
	log.Printf("[idle-stop] task %s %s", t.ID, summary)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
	e.startDeadlineCoordinator(ctx, t)
	return true
}

// idleDurationText 把空转时长写成给人看的粗粒度文字，例如「3 小时 12 分」「40 分钟」。
func idleDurationText(d time.Duration) string {
	d = d.Round(time.Minute)
	if hours := int(d.Hours()); hours > 0 {
		return fmt.Sprintf("%d 小时 %d 分", hours, int(d.Minutes())%60)
	}
	return fmt.Sprintf("%d 分钟", max(int(d.Minutes()), 1))
}
