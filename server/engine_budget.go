package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// 预算网关（阶段 4.3）：token 与调用数两项限额，任务级与意图级各一份；到 80% 提醒一次、到 100% 结算。
//
// 记账不另建表：花销的出处是常开的计量表 llm_usage。任务账本（进程内）第一次用时从那里取基数，之后由
// 用量出口逐次累加；出口挂在任务的 LLM 运行时上（task_llm.go 的 budgetCtx），所有通道都经它。
// 结算与 1.4 / 4.2 同一套时序：stop_reason = budget → 协调器 → settleTask。
// 时长不算预算（任务级是 tasks.timeout_seconds，意图级是 agent 的 run_seconds），只在提醒与视图里带上。
const (
	settingTaskBudgetTokens   = "task_budget_tokens"
	settingTaskBudgetCalls    = "task_budget_calls"
	settingIntentBudgetTokens = "intent_budget_tokens"
	settingIntentBudgetCalls  = "intent_budget_calls"

	maxBudgetTokens = int64(1_000_000_000_000) // 1 万亿
	maxBudgetCalls  = int64(100_000_000)       // 1 亿次
)

const (
	budgetWarnPrefix   = "预算提醒："
	budgetSettlePrefix = "预算结算："
	budgetPlannerTitle = "【任务预算】"
)

// budgetLimits 是预算网关的四个设置；每个维度 0 = 不限。
type budgetLimits struct{ Task, Intent agent.Budget }

func budgetLimitsSetting(pg *db.DB) budgetLimits {
	return budgetLimits{
		Task: agent.Budget{
			Tokens: budgetSettingInt(pg, settingTaskBudgetTokens, maxBudgetTokens),
			Calls:  budgetSettingInt(pg, settingTaskBudgetCalls, maxBudgetCalls),
		},
		Intent: agent.Budget{
			Tokens: budgetSettingInt(pg, settingIntentBudgetTokens, maxBudgetTokens),
			Calls:  budgetSettingInt(pg, settingIntentBudgetCalls, maxBudgetCalls),
		},
	}
}

// budgetSettingInt 读一个限额：读不出来、不是整数、负数都当不限（0）；超上限的夹到上限。
func budgetSettingInt(pg *db.DB, key string, max int64) int64 {
	value, ok, err := pg.GetSetting(key)
	if err != nil || !ok {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return min(n, max)
}

// ---- 账本 ----

// taskBudget 是一个任务的预算账本（进程内，Engine.budgets）。字段由 mu 保护：用量出口在 LLM 调用的协程里
// 加账，规划轮开头刷新限额，两边可能同时来。
type taskBudget struct {
	mu      sync.Mutex
	limits  agent.Budget
	tokens  int64
	calls   int64
	warned  bool // 80% 提醒已经留过
	settled bool // 100% 已标记，等三个位置之一去结算
}

func newTaskBudget(limits agent.Budget) *taskBudget { return &taskBudget{limits: limits} }

func (b *taskBudget) spendLocked() agent.Spend {
	return agent.Spend{Tokens: b.tokens, Calls: b.calls}
}

// setLimits 换一份限额，并按当前花销重新判一次位置：调高之后不再算用尽（点了继续的任务才走得下去）、
// 回到提醒线之下则下次越线会再提醒；调低到花销之下当场算用尽。调低正好落进提醒区、而之前没提醒过时
// 返回 true，调用方当场留提醒。
func (b *taskBudget) setLimits(limits agent.Budget) (warnNow bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	level := limits.Level(b.spendLocked())
	warnNow = level == agent.LevelWarn && !b.warned
	b.limits = limits
	b.settled = level == agent.LevelExhausted
	b.warned = level >= agent.LevelWarn
	return warnNow
}

// seed 加上从 llm_usage 取回的基数。返回「基数一落就在提醒线之上」，调用方据此当场留提醒；直接落在
// 用尽之上的，只置用尽标记。
func (b *taskBudget) seed(s db.LLMSpend) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens += s.Tokens
	b.calls += s.Calls
	switch b.limits.Level(b.spendLocked()) {
	case agent.LevelWarn:
		if b.warned {
			return false
		}
		b.warned = true
		return true
	case agent.LevelExhausted:
		b.settled = true
		return false
	}
	return false
}

// add 记一笔花销，返回记完之后的位置，以及「刚过提醒线」「刚到用尽」两个只发生一次的信号。
func (b *taskBudget) add(s agent.Spend) (level agent.Level, warnNow, settleNow bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens += s.Tokens
	b.calls += s.Calls
	level = b.limits.Level(b.spendLocked())
	switch {
	case level == agent.LevelWarn && !b.warned:
		b.warned, warnNow = true, true
	case level == agent.LevelExhausted && !b.settled:
		b.settled, settleNow = true, true
	}
	return level, warnNow, settleNow
}

func (b *taskBudget) snapshot() (agent.Budget, agent.Spend) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limits, b.spendLocked()
}

// exhausted 报告任务预算是否已经用尽（在跑的 worker 据此收手）。
func (b *taskBudget) exhausted() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.settled
}

// plannerLine 是每轮规划带给规划者的一行预算；过了提醒线改成让他开始收尾。没设任务级预算时是空串。
func (b *taskBudget) plannerLine(t *Task) string {
	limits, spent := b.snapshot()
	if limits == (agent.Budget{}) {
		return ""
	}
	line := budgetPlannerTitle + "已用 " + budgetUsageText(limits, spent)
	if t != nil && t.TimeoutSeconds > 0 {
		line += "、" + budgetDurationText(t)
	}
	line += "。"
	if limits.Level(spent) >= agent.LevelWarn {
		line += "剩余预算不多了：不要再开新的大方向；把已经拿到的结论判目标、写回，只补派确有必要的小意图，开始收尾。"
	}
	return line
}

// warnText 是 80% 提醒活动里的话。
func (b *taskBudget) warnText() string {
	limits, spent := b.snapshot()
	return budgetWarnPrefix + "任务已用 " + budgetUsageText(limits, spent) + "，剩余不足两成。"
}

// settleText 是结算活动里「为什么」的那半句：哪些维度用完了。
func (b *taskBudget) settleText() string {
	limits, spent := b.snapshot()
	var reasons []string
	if limits.Tokens > 0 && spent.Tokens >= limits.Tokens {
		reasons = append(reasons, "token 预算已用完（"+budgetTokenText(spent.Tokens)+" / "+budgetTokenText(limits.Tokens)+"）")
	}
	if limits.Calls > 0 && spent.Calls >= limits.Calls {
		reasons = append(reasons, "调用数预算已用完（"+budgetCountText(spent.Calls)+" / "+budgetCountText(limits.Calls)+"）")
	}
	if len(reasons) == 0 {
		return "预算已用完"
	}
	return "任务的 " + strings.Join(reasons, "、")
}

// ---- 文字 ----

// budgetPercent 是已用占上限的整数百分比：向下取整，花了就是 1% 起，封顶 100%；没有上限或没用是 0。
func budgetPercent(used, limit int64) int64 {
	if limit <= 0 || used <= 0 {
		return 0
	}
	return min(max(used*100/limit, 1), 100)
}

// budgetTokenText 把 token 数写成给人看的：万以下用千分位，往上用「万」「亿」。
func budgetTokenText(n int64) string {
	switch {
	case n < 10_000:
		return budgetCountText(n)
	case n < 100_000_000:
		return budgetUnitText(float64(n)/10_000, "万")
	default:
		return budgetUnitText(float64(n)/100_000_000, "亿")
	}
}

// budgetUnitText：不到 1000 的保留一位小数（6.2 亿），整的去掉小数（10 亿），往上取整（6200 万）。
func budgetUnitText(x float64, unit string) string {
	number := fmt.Sprintf("%.0f", x)
	if x < 1000 {
		number = strings.TrimSuffix(fmt.Sprintf("%.1f", x), ".0")
	}
	return number + " " + unit
}

func budgetCountText(n int64) string {
	in := strconv.FormatInt(n, 10)
	var out []byte
	for i, r := range in {
		if i > 0 && (len(in)-i)%3 == 0 && r != '-' {
			out = append(out, ',')
		}
		out = append(out, byte(r))
	}
	return string(out)
}

// budgetDimensionText 把一个维度写成「token 62%（6.2 亿 / 10 亿）」；调用数用千分位。
func budgetDimensionText(name string, used, limit int64) string {
	format := budgetCountText
	if name == "token" {
		format = budgetTokenText
	}
	return fmt.Sprintf("%s %d%%（%s / %s）", name, budgetPercent(used, limit), format(used), format(limit))
}

// budgetUsageText 列出所有限额的维度：「token 62%（…）、调用 45%（…）」。
func budgetUsageText(limits agent.Budget, spent agent.Spend) string {
	var parts []string
	if limits.Tokens > 0 {
		parts = append(parts, budgetDimensionText("token", spent.Tokens, limits.Tokens))
	}
	if limits.Calls > 0 {
		parts = append(parts, budgetDimensionText("调用", spent.Calls, limits.Calls))
	}
	return strings.Join(parts, "、")
}

// budgetDurationText 是时限这个维度：「时长 16%（已用 10 分钟 / 上限 1 小时 0 分）」。
func budgetDurationText(t *Task) string {
	state := t.lifecycleSnapshot()
	elapsed := int64(0)
	if state.FirstRunAt > 0 {
		elapsed = max(time.Now().Unix()-state.FirstRunAt, 0)
	}
	limit := int64(t.TimeoutSeconds)
	return fmt.Sprintf("时长 %d%%（已用 %s / 上限 %s）", budgetPercent(elapsed, limit),
		idleDurationText(time.Duration(elapsed)*time.Second), idleDurationText(time.Duration(limit)*time.Second))
}

// budgetStateName 是用量接口里的状态：ok / warn / exhausted。
func budgetStateName(limits agent.Budget, spent agent.Spend) string {
	switch limits.Level(spent) {
	case agent.LevelExhausted:
		return "exhausted"
	case agent.LevelWarn:
		return "warn"
	default:
		return "ok"
	}
}

// ---- 引擎 ----

// refreshBudget 在每轮规划开头、worker 领意图前（账本还没有时）调：保证任务的账本存在并刷新限额。
// 账本对每个活着的任务都建——之后打开限额就生效，不用再补基数。
func (e *Engine) refreshBudget(t *Task) *taskBudget {
	return e.refreshBudgetWith(t, budgetLimitsSetting(e.m.pg).Task)
}

func (e *Engine) refreshBudgetWith(t *Task, limits agent.Budget) *taskBudget {
	if v, ok := e.budgets.Load(t.ID); ok {
		b := v.(*taskBudget)
		if b.setLimits(limits) {
			e.warnBudget(t, b)
		}
		return b
	}
	return e.seedBudget(t, limits)
}

// seedBudget 建账本并取基数。次序有讲究：先向库要切口（库时钟），再把账本放进 map（此后用量出口开始
// 累加），最后查切口之前的行。切口之前入库的行，它的出口一定在账本存在之前跑过（没算进内存）——不会重复；
// 切口之后入库的行由出口算。唯一的缝：出口跑在账本入 map 之前、行却写在切口之后的调用会两头都不算，
// 这个窗口是取库时钟那一个来回（亚毫秒），每个任务每个进程只经过一次，最多漏掉一次调用的量。
// 并发的调用只有一个建得成，其余拿现成的。
func (e *Engine) seedBudget(t *Task, limits agent.Budget) *taskBudget {
	cut, err := e.m.pg.DBNow(context.Background())
	if err != nil {
		log.Printf("[budget] task %s 取库时钟失败，基数改用全部计量行: %v", t.ID, err)
		cut = time.Time{}
	}
	actual, loaded := e.budgets.LoadOrStore(t.ID, newTaskBudget(limits))
	b := actual.(*taskBudget)
	if loaded {
		return b
	}
	spend, err := e.m.pg.TaskLLMSpend(context.Background(), t.ID, cut)
	if err != nil {
		log.Printf("[budget] task %s 取预算基数失败，从 0 起算: %v", t.ID, err)
		return b
	}
	if b.seed(spend) {
		e.warnBudget(t, b)
	}
	return b
}

func (e *Engine) taskBudgetOf(taskID string) *taskBudget {
	v, ok := e.budgets.Load(taskID)
	if !ok {
		return nil
	}
	return v.(*taskBudget)
}

// usageSink 是任务的用量出口，由它的 LLM 运行时挂到 ctx 上。
func (e *Engine) usageSink(taskID string) func(llm.Usage) {
	return func(u llm.Usage) { e.noteLLMSpend(taskID, u) }
}

// noteLLMSpend 记一次调用：累加，过提醒线留一条活动，到用尽只置标记并唤醒规划者——结算在规划轮开头 /
// 领意图前 / 意图跑完做（出口跑在 LLM 调用的协程里，不碰协调器）。账本还没建的任务不动，之后取基数时
// 会把它的调用算进去。
func (e *Engine) noteLLMSpend(taskID string, u llm.Usage) {
	b := e.taskBudgetOf(taskID)
	if b == nil {
		return
	}
	_, warnNow, settleNow := b.add(agent.SpendOf(u))
	if !warnNow && !settleNow {
		return
	}
	if e.m == nil {
		return
	}
	t, ok := e.m.Task(taskID)
	if !ok {
		return
	}
	if warnNow {
		e.warnBudget(t, b)
	}
	if settleNow {
		log.Printf("[budget] task %s %s，等规划轮 / 领意图 / 意图跑完时结算", t.ID, b.settleText())
		t.Notify()
	}
}

func (e *Engine) warnBudget(t *Task, b *taskBudget) {
	log.Printf("[budget] task %s %s", t.ID, b.warnText())
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: b.warnText()})
}

// claimBudgetSettle：任务预算已用尽就落判定（stop_reason = budget）、留一条活动、起协调器收尾。
// 返回 true = 调用方这一轮该停（规划轮不再进行）。判定本身在内存账本上做，落库用事务，与空转判定同形。
func (e *Engine) claimBudgetSettle(ctx context.Context, t *Task) bool {
	b := e.taskBudgetOf(t.ID)
	if b == nil || !b.exhausted() {
		return false
	}
	// 内存里的状态闸与库里的判定条件对齐：刚点了暂停 / 正在删除、收尾中或已是终态的任务不动。
	state := t.lifecycleSnapshot()
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) || isTerminalStatus(state.Status) {
		return false
	}
	if state.StopReason == db.StopReasonBudget {
		// 上次判定该停、收尾没做完（多半是重启打断）：协调器把它做完。
		e.startDeadlineCoordinator(ctx, t)
		return true
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return false
	}
	won, err := e.m.pg.ClaimBudgetSettle(ctx, id)
	if err != nil {
		log.Printf("[budget] task %s 预算结算判定失败: %v", t.ID, err)
		return false
	}
	if !won {
		// 别人先判了（时限 / 无成果 / 空转），那一条收尾路径自己会走。
		return false
	}
	t.updateLifecycle(func(s *taskLifecycleState) { s.StopReason = db.StopReasonBudget })
	// Workers may settle a seeded task before any planner round. The coordinator
	// owns its own idempotency and waits for the current worker to drain.
	e.startDeadlineCoordinator(ctx, t)
	summary := budgetSettlePrefix + b.settleText() + "，任务自动收尾。要继续就调高预算后再点继续"
	log.Printf("[budget] task %s %s", t.ID, summary)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
	e.startDeadlineCoordinator(ctx, t)
	return true
}

// budgetBlocksClaim 是 worker 领意图前的闸：任务预算已用尽就不再领，并顺手把结算做掉。
func (e *Engine) budgetBlocksClaim(ctx context.Context, t *Task) bool {
	b := e.taskBudgetOf(t.ID)
	if b == nil {
		b = e.refreshBudget(t)
	}
	if !b.exhausted() {
		return false
	}
	e.claimBudgetSettle(ctx, t)
	return true
}

// budgetForRun 在一条意图开跑前调：刷新任务账本，并按需建这次的意图账本——意图级设了限额，或任务级
// 设了限额（在跑的 worker 要知道任务什么时候用尽）才建；都没设就是 nil，钩子链原样不动。
func (e *Engine) budgetForRun(t *Task) (*taskBudget, *agent.IntentBudget) {
	limits := budgetLimitsSetting(e.m.pg)
	ledger := e.refreshBudgetWith(t, limits.Task)
	if limits == (budgetLimits{}) {
		return ledger, nil
	}
	var taskDone func() bool
	if limits.Task != (agent.Budget{}) {
		taskDone = ledger.exhausted
	}
	return ledger, agent.NewIntentBudget(limits.Intent, taskDone)
}

// ---- 接口 ----

// budgetUsage：GET /api/budget/usage?task=<任务号>。任务的花销直接聚合 llm_usage（与进程内的账本无关，
// 任何时刻看都准），连同四个限额、时限与按 80% / 100% 判出来的状态一起给。
func (s *Server) budgetUsage(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("task"))
	if id == "" {
		writeErr(w, 400, "missing task")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeJSON(w, 200, map[string]any{})
		return
	}
	spend, err := pg.TaskLLMSpend(r.Context(), id, time.Time{})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	limits := budgetLimitsSetting(pg)
	var timeout, firstRun int64
	if t, ok := s.m.Task(id); ok {
		state := t.lifecycleSnapshot()
		timeout, firstRun = int64(t.TimeoutSeconds), state.FirstRunAt
	} else if num, convErr := strconv.ParseInt(id, 10, 64); convErr == nil {
		if stored, getErr := pg.GetTask(num); getErr == nil && stored != nil {
			timeout = int64(stored.TimeoutSeconds)
			if stored.FirstRunAt != nil {
				firstRun = stored.FirstRunAt.Unix()
			}
		}
	}
	writeJSON(w, 200, map[string]any{
		"spent_tokens": spend.Tokens, "spent_calls": spend.Calls,
		"task_budget_tokens": limits.Task.Tokens, "task_budget_calls": limits.Task.Calls,
		"intent_budget_tokens": limits.Intent.Tokens, "intent_budget_calls": limits.Intent.Calls,
		"timeout_seconds": timeout, "first_run_at": firstRun,
		"state": budgetStateName(limits.Task, agent.Spend{Tokens: spend.Tokens, Calls: spend.Calls}),
	})
}
