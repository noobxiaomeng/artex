package server

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

var budgetSettingKeys = []string{settingTaskBudgetTokens, settingTaskBudgetCalls, settingIntentBudgetTokens, settingIntentBudgetCalls}

// setBudget 写四个预算设置（0 = 不限），用例结束删掉。
func setBudget(t *testing.T, m *Manager, taskTokens, taskCalls, intentTokens, intentCalls int64) {
	t.Helper()
	for key, value := range map[string]int64{
		settingTaskBudgetTokens: taskTokens, settingTaskBudgetCalls: taskCalls,
		settingIntentBudgetTokens: intentTokens, settingIntentBudgetCalls: intentCalls,
	} {
		if err := m.pg.SetSetting(key, strconv.FormatInt(value, 10)); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { clearBudgetSettings(t, m) })
}

func clearBudgetSettings(t *testing.T, m *Manager) {
	t.Helper()
	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2,$3,$4)`, budgetSettingKeys[0], budgetSettingKeys[1], budgetSettingKeys[2], budgetSettingKeys[3])
}

// insertUsageRows 给任务造 calls 行计量（每行 tokens 个 token），用例结束删掉。
func insertUsageRows(t *testing.T, m *Manager, taskID string, tokens int64, calls int64) {
	t.Helper()
	profile := "budget-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile) })
	for range calls {
		if _, err := m.pg.Exec(`INSERT INTO llm_usage(task_id, worker, model, profile_name, input_tokens, output_tokens, status) VALUES ($1, 'worker', 'm', $2, $3, 0, 'ok')`,
			taskID, profile, tokens); err != nil {
			t.Fatal(err)
		}
	}
}

// budgetNotes 读任务活动里 system / text 且以 prefix 开头的说明。
func budgetNotes(t *testing.T, m *Manager, explorationID int64, prefix string) []string {
	t.Helper()
	return budgetSummaries(t, m, `SELECT summary FROM activity WHERE exploration_id=$1 AND worker='system' AND kind='text' AND summary LIKE $2`, explorationID, prefix+"%")
}

// budgetWorkerNotes 读 worker 名下、以 prefix 开头的说明——意图级的拦截活动记在执行它的 worker 名下。
func budgetWorkerNotes(t *testing.T, m *Manager, explorationID int64, prefix string) []string {
	t.Helper()
	return budgetSummaries(t, m, `SELECT summary FROM activity WHERE exploration_id=$1 AND worker<>'system' AND kind='text' AND summary LIKE $2`, explorationID, prefix+"%")
}

func budgetSummaries(t *testing.T, m *Manager, query string, args ...any) []string {
	t.Helper()
	rows, err := m.pg.Query(query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var summary string
		if err := rows.Scan(&summary); err != nil {
			t.Fatal(err)
		}
		out = append(out, summary)
	}
	return out
}

func budgetSpent(t *testing.T, b *taskBudget) agent.Spend {
	t.Helper()
	_, spent := b.snapshot()
	return spent
}

// 四个设置：没设就是不限；库里被直接写坏的值（负数、不是整数）当不限，超上限的夹到上限。
func TestBudgetLimitsSetting(t *testing.T) {
	m, _, _ := newIdleTask(t, "limits")
	if got := budgetLimitsSetting(m.pg); got != (budgetLimits{}) {
		t.Fatalf("没设置时应全部不限，实际 %+v", got)
	}
	setBudget(t, m, 1_000_000, 500, 30_000_000, 400)
	want := budgetLimits{Task: agent.Budget{Tokens: 1_000_000, Calls: 500}, Intent: agent.Budget{Tokens: 30_000_000, Calls: 400}}
	if got := budgetLimitsSetting(m.pg); got != want {
		t.Fatalf("budgetLimitsSetting() = %+v，应为 %+v", got, want)
	}
	for value, wantTokens := range map[string]int64{"-5": 0, "abc": 0, "": 0, "9999999999999999": maxBudgetTokens} {
		if err := m.pg.SetSetting(settingTaskBudgetTokens, value); err != nil {
			t.Fatal(err)
		}
		if got := budgetLimitsSetting(m.pg).Task.Tokens; got != wantTokens {
			t.Fatalf("库里写着 %q 时读到 %d，期望 %d", value, got, wantTokens)
		}
	}
	if err := m.pg.SetSetting(settingIntentBudgetCalls, "99999999999"); err != nil {
		t.Fatal(err)
	}
	if got := budgetLimitsSetting(m.pg).Intent.Calls; got != maxBudgetCalls {
		t.Fatalf("意图调用数超上限应夹到 %d，实际 %d", maxBudgetCalls, got)
	}
}

func TestBudgetText(t *testing.T) {
	type pair struct{ used, limit int64 }
	for p, want := range map[pair]int64{pair{620, 1000}: 62, pair{0, 1000}: 0, pair{1, 1000}: 1, pair{1500, 1000}: 100, pair{5, 0}: 0} {
		if got := budgetPercent(p.used, p.limit); got != want {
			t.Fatalf("budgetPercent(%d, %d) = %d，期望 %d", p.used, p.limit, got, want)
		}
	}
	for n, want := range map[int64]string{9865: "9,865", 61_234_567: "6123 万", 62_000_000: "6200 万", 1_850_000_000: "18.5 亿", 1_000_000_000: "10 亿", 0: "0", 620_000_000: "6.2 亿"} {
		if got := budgetTokenText(n); got != want {
			t.Fatalf("budgetTokenText(%d) = %q，期望 %q", n, got, want)
		}
	}
	if got := budgetDimensionText("token", 620_000_000, 1_000_000_000); got != "token 62%（6.2 亿 / 10 亿）" {
		t.Fatalf("token 维度 = %q", got)
	}
	if got := budgetDimensionText("调用", 4500, 10000); got != "调用 45%（4,500 / 10,000）" {
		t.Fatalf("调用维度 = %q", got)
	}
	limits := agent.Budget{Tokens: 1000, Calls: 10}
	for spent, want := range map[agent.Spend]string{{Tokens: 100, Calls: 1}: "ok", {Tokens: 800, Calls: 1}: "warn", {Tokens: 900, Calls: 10}: "exhausted"} {
		if got := budgetStateName(limits, spent); got != want {
			t.Fatalf("budgetStateName(%+v) = %q，期望 %q", spent, got, want)
		}
	}
}

// 任务账本：累加、过 80% 提醒一次、到 100% 标记一次；基数与限额的更新。
func TestTaskBudgetLedger(t *testing.T) {
	b := newTaskBudget(agent.Budget{Tokens: 1000, Calls: 10})
	if _, warn, settle := b.add(agent.Spend{Tokens: 790, Calls: 1}); warn || settle {
		t.Fatalf("79%% 不该提醒也不该结算：warn=%v settle=%v", warn, settle)
	}
	level, warn, settle := b.add(agent.Spend{Tokens: 10})
	if level != agent.LevelWarn || !warn || settle {
		t.Fatalf("到 80%% 应提醒一次：level=%v warn=%v settle=%v", level, warn, settle)
	}
	if _, warn, _ = b.add(agent.Spend{Tokens: 100}); warn {
		t.Fatal("提醒只做一次")
	}
	level, _, settle = b.add(agent.Spend{Tokens: 100}) // 1000
	if level != agent.LevelExhausted || !settle || !b.exhausted() {
		t.Fatalf("到 100%% 应标记结算：level=%v settle=%v exhausted=%v", level, settle, b.exhausted())
	}
	if _, _, settle = b.add(agent.Spend{Tokens: 5}); settle {
		t.Fatal("结算标记只做一次")
	}
	// 基数一落就在提醒线之上：提醒标记跟着置上（之后的调用不会再提醒第二次）。
	hot := newTaskBudget(agent.Budget{Tokens: 1000})
	if !hot.seed(db.LLMSpend{Tokens: 850, Calls: 1}) {
		t.Fatal("基数落在提醒线之上时应报告「刚过提醒线」")
	}
	if _, warn, _ := hot.add(agent.Spend{Tokens: 10}); warn {
		t.Fatal("基数已经提醒过，不该再提醒")
	}
	full := newTaskBudget(agent.Budget{Tokens: 1000})
	if full.seed(db.LLMSpend{Tokens: 1200, Calls: 1}) || !full.exhausted() {
		t.Fatalf("基数落在 100%% 之上：不算「刚过提醒线」，但应已用尽，实际 exhausted=%v", full.exhausted())
	}
	b.seed(db.LLMSpend{Tokens: 50, Calls: 2})
	if got := budgetSpent(t, b); got != (agent.Spend{Tokens: 1055, Calls: 3}) {
		t.Fatalf("基数应加上去，实际 %+v", got)
	}
	// 换限额：调高之后不再算用尽，再过提醒线会再提醒；调低到花销之下当场算用尽。
	if b.setLimits(agent.Budget{Tokens: 2000, Calls: 9}) { // token 52%、调用 33%
		t.Fatal("换完限额没落在提醒区，不该报告")
	}
	if limits, _ := b.snapshot(); limits != (agent.Budget{Tokens: 2000, Calls: 9}) {
		t.Fatalf("限额没刷新：%+v", limits)
	}
	if b.exhausted() {
		t.Fatal("调高到花销之上之后不该还算用尽")
	}
	if _, warn, _ := b.add(agent.Spend{Tokens: 600}); !warn { // token 82%
		t.Fatal("调高之后再过提醒线应再提醒一次")
	}
	if b.setLimits(agent.Budget{Tokens: 2000, Calls: 3}) { // 调用 100%：直接用尽，不算「落进提醒区」
		t.Fatal("调低到用尽不该按提醒区报告")
	}
	if !b.exhausted() {
		t.Fatal("调低到花销之下应当场算用尽")
	}
	if b.setLimits(agent.Budget{Tokens: 2000, Calls: 10}) { // 放宽到调用 30%、token 82%
		t.Fatal("这个提醒区已经提醒过，不该再报告")
	}
	if b.exhausted() {
		t.Fatal("放宽之后不该还算用尽")
	}
	if _, warn, _ := b.add(agent.Spend{Tokens: 1}); warn {
		t.Fatal("落在提醒区期间不该重复提醒")
	}
	// 一步跳到用尽（没提醒过）之后放宽到提醒区：这时候要报告一次，再刷新不重复。
	jumped := newTaskBudget(agent.Budget{Tokens: 1000})
	if _, _, settle := jumped.add(agent.Spend{Tokens: 1000}); !settle {
		t.Fatal("一步到用尽应标记结算")
	}
	if !jumped.setLimits(agent.Budget{Tokens: 1200}) { // 83%
		t.Fatal("从用尽放宽到提醒区、之前没提醒过：应报告一次")
	}
	if jumped.setLimits(agent.Budget{Tokens: 1200}) {
		t.Fatal("再刷新不该重复报告")
	}

	if got := newTaskBudget(agent.Budget{}).plannerLine(&Task{}); got != "" {
		t.Fatalf("没设任务级预算时预算行应是空串（等于没带），实际 %q", got)
	}
	line := newTaskBudget(agent.Budget{Tokens: 1_000_000_000, Calls: 10_000})
	line.seed(db.LLMSpend{Tokens: 620_000_000, Calls: 4500})
	got := line.plannerLine(&Task{})
	for _, want := range []string{"【任务预算】已用", "token 62%", "调用 45%"} {
		if !strings.Contains(got, want) {
			t.Fatalf("预算行里应有 %q，实际 %q", want, got)
		}
	}
	if strings.Contains(got, "时长") || strings.Contains(got, "开始收尾") {
		t.Fatalf("没到提醒线、没有时限时不该有时长与收尾指令：%q", got)
	}
	timed := &Task{TimeoutSeconds: 3600}
	timed.updateLifecycle(func(s *taskLifecycleState) { s.FirstRunAt = time.Now().Add(-10 * time.Minute).Unix() })
	if got := line.plannerLine(timed); !strings.Contains(got, "时长 16%") {
		t.Fatalf("有时限的任务预算行里应有时长，实际 %q", got)
	}
	warm := newTaskBudget(agent.Budget{Tokens: 1000})
	warm.seed(db.LLMSpend{Tokens: 850})
	if got := warm.plannerLine(&Task{}); !strings.Contains(got, "开始收尾") || !strings.Contains(got, "token 85%") {
		t.Fatalf("过了提醒线应收紧措辞，实际 %q", got)
	}
	if got := warm.warnText(); !strings.HasPrefix(got, "预算提醒：任务已用 token 85%") || !strings.Contains(got, "剩余不足两成") {
		t.Fatalf("提醒活动 = %q", got)
	}
	both := newTaskBudget(agent.Budget{Tokens: 1000, Calls: 10})
	both.seed(db.LLMSpend{Tokens: 1000, Calls: 10})
	if got := both.settleText(); got != "任务的 token 预算已用完（1,000 / 1,000）、调用数预算已用完（10 / 10）" {
		t.Fatalf("结算说明 = %q", got)
	}
}

// 账本第一次建的时候从 llm_usage 取基数；建之前进来的用量不算（基数里已经有它），建之后逐次累加；再刷新不重复取。
// 没设预算的任务也有账本（之后打开限额就生效），只是限额为零。
func TestBudgetLedgerSeedsFromUsage(t *testing.T) {
	// 「没设预算」这一段要排在写设置之前：设置在库里是全局的。
	m2, task2, _ := newIdleTask(t, "no budget")
	insertUsageRows(t, m2, task2.ID, 10, 2)
	b2 := NewEngine(m2).refreshBudget(task2)
	if limits, spent := b2.snapshot(); limits != (agent.Budget{}) || spent != (agent.Spend{Tokens: 20, Calls: 2}) {
		t.Fatalf("没设预算：限额为零、基数照取，实际 limits=%+v spent=%+v", limits, spent)
	}

	m, task, _ := newIdleTask(t, "seed")
	setBudget(t, m, 1_000_000, 0, 0, 0)
	insertUsageRows(t, m, task.ID, 100, 3)
	e := NewEngine(m)
	e.noteLLMSpend(task.ID, llm.Usage{InputTokens: 7})
	b := e.refreshBudget(task)
	if got := budgetSpent(t, b); got != (agent.Spend{Tokens: 300, Calls: 3}) {
		t.Fatalf("基数应是 llm_usage 里的 300 token / 3 次，实际 %+v", got)
	}
	e.noteLLMSpend(task.ID, llm.Usage{InputTokens: 10, OutputTokens: 5})
	if got := budgetSpent(t, b); got != (agent.Spend{Tokens: 315, Calls: 4}) {
		t.Fatalf("账本建之后的调用应累加，实际 %+v", got)
	}
	e.refreshBudget(task)
	if got := budgetSpent(t, b); got != (agent.Spend{Tokens: 315, Calls: 4}) {
		t.Fatalf("再刷新不该重复取基数，实际 %+v", got)
	}
	if err := m.pg.SetSetting(settingTaskBudgetCalls, "9"); err != nil {
		t.Fatal(err)
	}
	e.refreshBudget(task)
	if limits, _ := b.snapshot(); limits != (agent.Budget{Tokens: 1_000_000, Calls: 9}) {
		t.Fatalf("刷新应带上新的限额，实际 %+v", limits)
	}
}

// 基数一取回来就在提醒线之上（重启之后、或给已经花了不少的任务打开预算）：当场留一条提醒。
func TestBudgetLedgerWarnsWhenSeedAlreadyHot(t *testing.T) {
	m, task, _ := newIdleTask(t, "hot seed")
	setBudget(t, m, 1000, 0, 0, 0)
	insertUsageRows(t, m, task.ID, 100, 8)
	e := NewEngine(m)
	e.refreshBudget(task)
	if notes := budgetNotes(t, m, task.ExpID, "预算提醒："); len(notes) != 1 || !strings.Contains(notes[0], "token 80%") {
		t.Fatalf("基数落在提醒线之上应留一条提醒，实际 %v", notes)
	}
}

// 结算之后改限额：调高——刷新一次账本就回到没用尽（点了继续的任务不会再被立刻结算，花销不清零）；
// 调低正好落进提醒区——当场留一条提醒，只留一条。
func TestBudgetLedgerFollowsChangedLimit(t *testing.T) {
	m, task, _ := newIdleTask(t, "changed limit")
	setBudget(t, m, 1000, 0, 0, 0)
	e := NewEngine(m)
	e.refreshBudget(task).add(agent.Spend{Tokens: 1000})
	if !e.refreshBudget(task).exhausted() {
		t.Fatal("限额没变时应仍是已用尽")
	}
	if err := m.pg.SetSetting(settingTaskBudgetTokens, "5000"); err != nil {
		t.Fatal(err)
	}
	if e.refreshBudget(task).exhausted() {
		t.Fatal("调高限额后账本不该还算用尽")
	}
	if notes := budgetNotes(t, m, task.ExpID, "预算提醒："); len(notes) != 0 {
		t.Fatalf("放宽到提醒线之上不该留提醒，实际 %v", notes)
	}
	if err := m.pg.SetSetting(settingTaskBudgetTokens, "1200"); err != nil { // 83%
		t.Fatal(err)
	}
	e.refreshBudget(task)
	if notes := budgetNotes(t, m, task.ExpID, "预算提醒："); len(notes) != 1 || !strings.Contains(notes[0], "token 83%") {
		t.Fatalf("调低到提醒区应当场留一条提醒并写明用量，实际 %v", notes)
	}
	e.refreshBudget(task)
	if notes := budgetNotes(t, m, task.ExpID, "预算提醒："); len(notes) != 1 {
		t.Fatalf("提醒只留一条，实际 %v", notes)
	}
}

// 用量出口：过 80% 留一条提醒活动，只留一条；到 100% 只标记，结算活动由结算时留。
func TestNoteLLMSpendWarnsOnceAt80(t *testing.T) {
	m, task, _ := newIdleTask(t, "warn")
	setBudget(t, m, 1000, 0, 0, 0)
	e := NewEngine(m)
	e.refreshBudget(task)
	for range 7 {
		e.noteLLMSpend(task.ID, llm.Usage{InputTokens: 100})
	}
	if notes := budgetNotes(t, m, task.ExpID, "预算提醒："); len(notes) != 0 {
		t.Fatalf("70%% 不该提醒，实际 %v", notes)
	}
	e.noteLLMSpend(task.ID, llm.Usage{InputTokens: 100})
	notes := budgetNotes(t, m, task.ExpID, "预算提醒：")
	if len(notes) != 1 || !strings.Contains(notes[0], "token 80%") {
		t.Fatalf("到 80%% 应恰好留一条提醒并写明用量，实际 %v", notes)
	}
	e.noteLLMSpend(task.ID, llm.Usage{InputTokens: 50})
	if notes = budgetNotes(t, m, task.ExpID, "预算提醒："); len(notes) != 1 {
		t.Fatalf("提醒只留一条，实际 %v", notes)
	}
	e.noteLLMSpend(task.ID, llm.Usage{InputTokens: 150})
	if b := e.taskBudgetOf(task.ID); b == nil || !b.exhausted() {
		t.Fatal("到 100%% 应标记为已用尽")
	}
	if notes = budgetNotes(t, m, task.ExpID, "预算结算："); len(notes) != 0 {
		t.Fatalf("用量出口不该自己留结算活动，实际 %v", notes)
	}
	// 账本还不存在的任务：出口不动（之后取基数时会把它的调用算进去）。
	m2, task2, _ := newIdleTask(t, "no ledger")
	stranger := NewEngine(m2)
	stranger.noteLLMSpend(task2.ID, llm.Usage{InputTokens: 500})
	if b := stranger.taskBudgetOf(task2.ID); b != nil {
		t.Fatal("没建过账本的任务不该被出口凭空建出账本")
	}
}

// claimBudgetSettle：没用尽不判；用尽就落 stop_reason、留一条活动，协调器把收尾做完；收尾进行中不重复留活动。
func TestClaimBudgetSettle(t *testing.T) {
	t.Run("没用尽：不判", func(t *testing.T) {
		m, task, id := newIdleTask(t, "settle idle")
		setBudget(t, m, 1000, 0, 0, 0)
		e := NewEngine(m)
		e.refreshBudget(task).add(agent.Spend{Tokens: 900})
		if e.claimBudgetSettle(t.Context(), task) {
			t.Fatal("没用尽不该拦下")
		}
		if row := idleClockOf(t, m, id); row.stopReason != "" {
			t.Fatalf("没用尽却落了 stop_reason：%q", row.stopReason)
		}
	})
	t.Run("用尽：落 stop_reason、留一条活动，协调器把收尾做完", func(t *testing.T) {
		m, task, id := newIdleTask(t, "settle due")
		turnOffIdleSettle(t, m)
		setBudget(t, m, 1000, 0, 0, 0)
		e := NewEngine(m)
		provider := &scriptedLLMProvider{err: errors.New("test final planner unavailable")}
		planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
		e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, &agent.Worker{} })
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		e.refreshBudget(task).add(agent.Spend{Tokens: 1000})
		if !e.claimBudgetSettle(ctx, task) {
			t.Fatal("用尽应拦下")
		}
		if state := task.lifecycleSnapshot(); state.StopReason != db.StopReasonBudget || state.Status != "running" {
			t.Fatalf("判定之后内存态 stop_reason = %q status = %q", state.StopReason, state.Status)
		}
		if row := idleClockOf(t, m, id); row.stopReason != db.StopReasonBudget {
			t.Fatalf("库里的 stop_reason = %q，期望 %q", row.stopReason, db.StopReasonBudget)
		}
		notes := budgetNotes(t, m, task.ExpID, "预算结算：")
		if len(notes) != 1 || !strings.Contains(notes[0], "token 预算已用完") || !strings.Contains(notes[0], "调高预算") {
			t.Fatalf("应恰好留一条预算结算活动并写明怎么继续，实际 %v", notes)
		}
		if !waitTaskStatus(m, task.ID, "timeout") {
			t.Fatalf("协调器没把收尾做完，状态 %s", m.TaskStatus(task.ID))
		}
		state := task.lifecycleSnapshot()
		if state.StopReason != db.StopReasonBudget || !e.isSettling(task.ID) {
			t.Fatalf("收尾后的状态不对：%+v", state)
		}
		if provider.calls != 1 {
			t.Fatalf("应只跑终局那一轮规划（1 次模型调用），实际 %d 次", provider.calls)
		}
		if dto := taskDTO(task, "timeout"); dto.StopReason != db.StopReasonBudget {
			t.Fatalf("DTO 的 stop_reason = %q", dto.StopReason)
		}
	})
	t.Run("收尾进行中：不重复判、不重复留活动", func(t *testing.T) {
		m, task, _ := newIdleTask(t, "settle again")
		setBudget(t, m, 1000, 0, 0, 0)
		e := NewEngine(m)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		e.refreshBudget(task).add(agent.Spend{Tokens: 1000})
		if !e.claimBudgetSettle(ctx, task) {
			t.Fatal("第一次应判中")
		}
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) && !e.isSettling(task.ID) {
			time.Sleep(20 * time.Millisecond)
		}
		if e.claimBudgetSettle(ctx, task) {
			t.Fatal("收尾已经在进行，不该再判一次")
		}
		if notes := budgetNotes(t, m, task.ExpID, "预算结算："); len(notes) != 1 {
			t.Fatalf("结算活动只留一条，实际 %v", notes)
		}
	})
	t.Run("暂停中不判", func(t *testing.T) {
		m, task, id := newIdleTask(t, "settle paused")
		setBudget(t, m, 1000, 0, 0, 0)
		e := NewEngine(m)
		e.refreshBudget(task).add(agent.Spend{Tokens: 1000})
		e.paused.Store(task.ID, true)
		defer e.paused.Delete(task.ID)
		if e.claimBudgetSettle(t.Context(), task) {
			t.Fatal("暂停中不该判")
		}
		if row := idleClockOf(t, m, id); row.stopReason != "" {
			t.Fatalf("暂停中却落了 stop_reason：%q", row.stopReason)
		}
	})
	t.Run("删除中不判", func(t *testing.T) {
		m, task, id := newIdleTask(t, "settle deleting")
		setBudget(t, m, 1000, 0, 0, 0)
		e := NewEngine(m)
		e.refreshBudget(task).add(agent.Spend{Tokens: 1000})
		e.deleting.Store(task.ID, true)
		defer e.deleting.Delete(task.ID)
		if e.claimBudgetSettle(t.Context(), task) {
			t.Fatal("删除中不该判")
		}
		if row := idleClockOf(t, m, id); row.stopReason != "" {
			t.Fatalf("删除中却落了 stop_reason：%q", row.stopReason)
		}
	})
	t.Run("内存里已是终态：不判", func(t *testing.T) {
		m, task, id := newIdleTask(t, "settle terminal")
		setBudget(t, m, 1000, 0, 0, 0)
		e := NewEngine(m)
		e.refreshBudget(task).add(agent.Spend{Tokens: 1000})
		task.updateLifecycle(func(s *taskLifecycleState) { s.Status = "done" })
		defer task.updateLifecycle(func(s *taskLifecycleState) { s.Status = "running" })
		if e.claimBudgetSettle(t.Context(), task) {
			t.Fatal("内存里已是终态不该判")
		}
		if row := idleClockOf(t, m, id); row.stopReason != "" {
			t.Fatalf("终态却落了 stop_reason：%q", row.stopReason)
		}
	})
	t.Run("已有别的停止原因：不判、不覆盖", func(t *testing.T) {
		m, task, id := newIdleTask(t, "settle other")
		if _, err := m.pg.Exec(`UPDATE tasks SET stop_reason='idle' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		setBudget(t, m, 1000, 0, 0, 0)
		e := NewEngine(m)
		e.refreshBudget(task).add(agent.Spend{Tokens: 1000})
		if e.claimBudgetSettle(t.Context(), task) {
			t.Fatal("已有别的停止原因不该再判")
		}
		if row := idleClockOf(t, m, id); row.stopReason != "idle" {
			t.Fatalf("不该覆盖已有的停止原因，实际 %q", row.stopReason)
		}
	})
	t.Run("已判过、收尾还没开始：接着收，不重复留活动", func(t *testing.T) {
		m, task, id := newIdleTask(t, "settle resumed")
		turnOffIdleSettle(t, m)
		setBudget(t, m, 1000, 0, 0, 0)
		if _, err := m.pg.Exec(`UPDATE tasks SET stop_reason='budget' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		task.updateLifecycle(func(s *taskLifecycleState) { s.StopReason = db.StopReasonBudget })
		provider := &scriptedLLMProvider{err: errors.New("test final planner unavailable")}
		planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
		e := NewEngine(m)
		e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, &agent.Worker{} })
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		e.refreshBudget(task).add(agent.Spend{Tokens: 1000})
		if !e.claimBudgetSettle(ctx, task) {
			t.Fatal("已判过、没收尾：应接着收（返回 true）")
		}
		if !waitTaskStatus(m, task.ID, "timeout") {
			t.Fatalf("协调器没把收尾做完，状态 %s", m.TaskStatus(task.ID))
		}
		if notes := budgetNotes(t, m, task.ExpID, "预算结算："); len(notes) != 0 {
			t.Fatalf("判过的不再重复留结算活动，实际 %v", notes)
		}
	})
}

func TestNeedsSettleCoordinatorBudget(t *testing.T) {
	if !needsSettleCoordinator(&Task{ID: "1", Status: "running", StopReason: db.StopReasonBudget}) {
		t.Fatal("预算判定该停、收尾没做完：需要协调器")
	}
	if needsSettleCoordinator(&Task{ID: "1", Status: "timeout", StopReason: db.StopReasonBudget}) {
		t.Fatal("预算收尾已完成（终态）：不需要协调器")
	}
}

// 重启续做：预算判定已落库、收尾被重启打断——重载后协调器把它做完，退出后把标记摘掉。
func TestBudgetCoordinatorFinishesInterruptedSettle(t *testing.T) {
	m, task, id := newIdleTask(t, "budget interrupted")
	if won, err := m.pg.ClaimBudgetSettle(t.Context(), id); err != nil || !won {
		t.Fatalf("判定：won=%v err=%v", won, err)
	}
	stored, err := m.pg.GetTask(id)
	if err != nil {
		t.Fatal(err)
	}
	task = taskFromPG(stored, task.Store, m.interceptor, m.pg, m.scopeSource())
	m.mu.Lock()
	m.tasks[task.ID] = task
	m.mu.Unlock()
	e := NewEngine(m)
	provider := &scriptedLLMProvider{err: errors.New("test final planner unavailable")}
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, &agent.Worker{} })
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	e.startDeadlineCoordinator(ctx, task)
	e.runtimeMu.Lock()
	rt := e.runtimes[task.ID]
	e.runtimeMu.Unlock()
	if rt == nil {
		t.Fatal("重载后没有为待收尾的任务起协调器")
	}
	done := make(chan struct{})
	go func() { rt.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("协调器没把收尾做完")
	}
	if m.TaskStatus(task.ID) != "timeout" || task.lifecycleSnapshot().StopReason != db.StopReasonBudget {
		t.Fatalf("协调器没收尾：status=%s stop_reason=%q", m.TaskStatus(task.ID), task.lifecycleSnapshot().StopReason)
	}
	if _, exists := e.coordStarted.Load(task.ID); exists {
		t.Fatal("协调器退出后标记没摘掉")
	}
}

// 走真实 Engine.Run：预算已经用尽的任务在第一轮规划开头就被判下——常规规划轮一次都没跑，
// 终局那一轮用的是预算的收尾词；活动里留一条「预算结算」。
func TestPlannerLoopSettlesBudgetTaskBeforePlanning(t *testing.T) {
	m, task, _ := newIdleTask(t, "budget loop")
	turnOffIdleSettle(t, m)
	setBudget(t, m, 1000, 0, 0, 0)
	insertUsageRows(t, m, task.ID, 1000, 1)
	provider := &idleRecordingProvider{}
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, &agent.Worker{} })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.Run(ctx, task)
	if !waitTaskStatus(m, task.ID, "timeout") {
		t.Fatalf("规划循环没把预算用尽的任务收尾，状态 %s", m.TaskStatus(task.ID))
	}
	state := task.lifecycleSnapshot()
	if state.StopReason != db.StopReasonBudget {
		t.Fatalf("stop_reason = %q，期望 %q", state.StopReason, db.StopReasonBudget)
	}
	calls, inputs := provider.snapshot()
	if calls != 1 {
		t.Fatalf("应只跑终局那一轮规划（1 次模型调用），实际 %d 次", calls)
	}
	if !strings.Contains(inputs[0], "整个任务的预算已用完") || strings.Contains(inputs[0], "超时上限") {
		t.Fatalf("终局那一轮应用预算的收尾词、不提超时：%s", inputs[0][max(0, len(inputs[0])-400):])
	}
	if notes := budgetNotes(t, m, task.ExpID, "预算结算："); len(notes) != 1 {
		t.Fatalf("应恰好留一条预算结算活动，实际 %v", notes)
	}
	if rounds := budgetSummaries(t, m, `SELECT summary FROM activity WHERE exploration_id=$1 AND worker='planner' AND kind='round' AND summary LIKE '预算结算收尾%'`, task.ExpID); len(rounds) != 1 {
		t.Fatalf("终局那一轮的轮次记录应写着「预算结算收尾」，实际 %v", rounds)
	}
}

// 走真实 Engine.Run：设了任务预算时每轮规划的输入里带一行预算；过了提醒线措辞收紧，提醒活动只留一条。
func TestPlannerLoopCarriesBudgetLine(t *testing.T) {
	m, task, _ := newIdleTask(t, "budget line")
	turnOffIdleSettle(t, m)
	if _, err := task.Store.AddNode(db.KindGoal, map[string]any{"summary": "找出问题"}, 0, "open", "user", nil); err != nil {
		t.Fatal(err)
	}
	setBudget(t, m, 1000, 10, 0, 0)
	insertUsageRows(t, m, task.ID, 150, 4) // token 60%、调用 40%
	provider := &idleRecordingProvider{}
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 3)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, nil })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.Run(ctx, task)
	if !waitModelCalls(provider, 1) {
		t.Fatal("首轮规划没跑起来")
	}
	_, inputs := provider.snapshot()
	for _, want := range []string{"【任务预算】已用", "token 60%", "调用 40%"} {
		if !strings.Contains(inputs[0], want) {
			t.Fatalf("首轮输入里应有 %q，实际末尾：%s", want, inputs[0][max(0, len(inputs[0])-300):])
		}
	}
	if strings.Contains(inputs[0], "开始收尾") {
		t.Fatalf("还没过提醒线不该让它收尾：%s", inputs[0][max(0, len(inputs[0])-300):])
	}
	e.noteLLMSpend(task.ID, llm.Usage{InputTokens: 300}) // 90%
	task.Notify()
	if !waitModelCalls(provider, 2) {
		t.Fatal("第 2 轮规划没跑")
	}
	_, inputs = provider.snapshot()
	if !strings.Contains(inputs[1], "token 90%") || !strings.Contains(inputs[1], "开始收尾") {
		t.Fatalf("过了提醒线应写明用量并让它开始收尾：%s", inputs[1][max(0, len(inputs[1])-400):])
	}
	task.Notify()
	if !waitModelCalls(provider, 3) {
		t.Fatal("第 3 轮规划没跑")
	}
	if notes := budgetNotes(t, m, task.ExpID, "预算提醒："); len(notes) != 1 || !strings.Contains(notes[0], "token 90%") {
		t.Fatalf("提醒活动应恰好一条并写明用量，实际 %v", notes)
	}
}

// 走真实 Engine.Run：任务跑着的时候预算被花光（这里是用量出口直接记账）——出口只置标记并唤醒规划者，
// 下一轮规划开头判下、收尾，不需要别的唤醒。常规规划轮只跑了开头那一轮，另有终局一轮。
func TestPlannerLoopSettlesWhenUsageExhaustsBudgetMidRun(t *testing.T) {
	m, task, _ := newIdleTask(t, "budget mid-run")
	turnOffIdleSettle(t, m)
	if _, err := task.Store.AddNode(db.KindGoal, map[string]any{"summary": "找出问题"}, 0, "open", "user", nil); err != nil {
		t.Fatal(err)
	}
	setBudget(t, m, 1000, 0, 0, 0)
	provider := &idleRecordingProvider{}
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 3)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, nil })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.Run(ctx, task)
	if !waitModelCalls(provider, 1) {
		t.Fatal("首轮规划没跑起来")
	}
	if e.taskBudgetOf(task.ID) == nil {
		t.Fatal("前置：首轮规划开头应已建好账本")
	}
	e.noteLLMSpend(task.ID, llm.Usage{InputTokens: 1000})
	if !waitTaskStatus(m, task.ID, "timeout") {
		t.Fatalf("预算被花光后规划循环没自己收尾，状态 %s", m.TaskStatus(task.ID))
	}
	if state := task.lifecycleSnapshot(); state.StopReason != db.StopReasonBudget {
		t.Fatalf("stop_reason = %q，期望 %q", state.StopReason, db.StopReasonBudget)
	}
	if calls, _ := provider.snapshot(); calls != 2 {
		t.Fatalf("常规一轮 + 终局一轮应是 2 次模型调用，实际 %d", calls)
	}
	if notes := budgetNotes(t, m, task.ExpID, "预算结算："); len(notes) != 1 {
		t.Fatalf("应恰好留一条预算结算活动，实际 %v", notes)
	}
}

// worker 领意图前的闸：账本还没有（规划轮还没跑过）时就地建并取基数——预算已经花光的任务一条意图都不该被领走。
func TestBudgetBlocksClaimSeedsLedger(t *testing.T) {
	m, task, _ := newIdleTask(t, "claim seeds")
	turnOffIdleSettle(t, m)
	setBudget(t, m, 100, 0, 0, 0)
	insertUsageRows(t, m, task.ID, 100, 1)
	e := NewEngine(m)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if e.taskBudgetOf(task.ID) != nil {
		t.Fatal("前置：账本还不该存在")
	}
	if !e.budgetBlocksClaim(ctx, task) {
		t.Fatal("预算已花光，应拦下领意图")
	}
	if b := e.taskBudgetOf(task.ID); b == nil || budgetSpent(t, b) != (agent.Spend{Tokens: 100, Calls: 1}) {
		t.Fatalf("闸应就地建账本并取到基数，实际 %+v", b)
	}

	m2, task2, _ := newIdleTask(t, "claim seeds left")
	insertUsageRows(t, m2, task2.ID, 10, 1)
	e2 := NewEngine(m2)
	if e2.budgetBlocksClaim(t.Context(), task2) {
		t.Fatal("预算没花光不该拦")
	}
	if b := e2.taskBudgetOf(task2.ID); b == nil || budgetSpent(t, b) != (agent.Spend{Tokens: 10, Calls: 1}) {
		t.Fatalf("没花光时账本也应建好，实际 %+v", b)
	}
}

// 走真实 Engine.Run：预算已用尽时 worker 一条意图都不领（模型一次都不被请求），任务被收尾。
func TestWorkerLoopClaimsNothingWhenBudgetExhausted(t *testing.T) {
	m, task, _ := newIdleTask(t, "claim gate")
	turnOffIdleSettle(t, m)
	setBudget(t, m, 100, 0, 0, 0)
	insertUsageRows(t, m, task.ID, 100, 1)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "fixture"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	planner := agent.NewPlanner(&idleRecordingProvider{}, "test", t.TempDir(), nil, 0, 1)
	workerProvider := &scriptedLLMProvider{err: errors.New("worker must not run")}
	worker := agent.NewWorker(workerProvider, "test", t.TempDir(), nil, 0, 2)
	worker.SetRunTimeout(30 * time.Second)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, worker })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.Run(ctx, task)
	if !waitTaskStatus(m, task.ID, "timeout") {
		t.Fatalf("预算用尽的任务没被收尾，状态 %s", m.TaskStatus(task.ID))
	}
	if state := task.lifecycleSnapshot(); state.StopReason != db.StopReasonBudget {
		t.Fatalf("stop_reason = %q", state.StopReason)
	}
	if workerProvider.calls != 0 {
		t.Fatalf("预算用尽后 worker 不该跑模型，实际 %d 次", workerProvider.calls)
	}
	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil || node.State != "open" {
		t.Fatalf("意图应留在 open（从没被领走），实际 node=%+v err=%v", node, err)
	}
}

// budgetProbeProvider 是一个只会调探针工具、每次请求报 10 个输入 token 的假模型；前 probeTurns 次调工具，之后只回一句话。
// requests 记每轮的消息、systems 记每轮的系统提示（都是序列化后的 JSON）。fail 不为空时每次请求都直接报这个错（模拟模型挂了）。
type budgetProbeProvider struct {
	probeTurns int
	fail       error
	requests   []string
	systems    []string
	turn       int
}

func (p *budgetProbeProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	raw, _ := json.Marshal(req.Messages)
	p.turn++
	turn := p.turn
	p.requests = append(p.requests, string(raw))
	p.systems = append(p.systems, strings.Join(req.System, "\n"))
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.fail != nil {
			yield(llm.StreamEvent{}, p.fail)
			return
		}
		if turn > p.probeTurns {
			idleEndTurn(yield)
			return
		}
		for _, ev := range []llm.StreamEvent{
			{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 10}},
			{Type: llm.SEToolUseStart, ToolID: "probe-" + strconv.Itoa(turn), ToolName: "BudgetProbe"},
			{Type: llm.SEToolInputJSON, Text: `{}`},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		} {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *budgetProbeProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// budgetSinkRuntime 学生产的任务 LLM 运行时：调模型前把任务的用量出口挂到 ctx 上（task_llm.go 的 budgetCtx）。
type budgetSinkRuntime struct {
	inner  llm.Provider
	attach func(context.Context) context.Context
}

func (r *budgetSinkRuntime) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return r.inner.Stream(r.attach(ctx), req)
}

func (r *budgetSinkRuntime) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return r.inner.Complete(r.attach(ctx), req)
}

// budgetProbeRun 走真实 runIntent：provider 外面照生产的样子包一层 llmrec.Recorder（用量出口从那里发出），
// 再套一个会把任务用量出口挂到 ctx 上的运行时。返回意图号、假模型、探针真实执行次数。
func budgetProbeRun(t *testing.T, e *Engine, task *Task, probeTurns int) (int64, *budgetProbeProvider, *atomic.Int64) {
	t.Helper()
	return budgetProbeRunSummary(t, e, task, probeTurns, "fixture")
}

// budgetProbeRunSummary 同 budgetProbeRun，但意图摘要由调用方给（摘要决定意图归哪个维度）。
func budgetProbeRunSummary(t *testing.T, e *Engine, task *Task, probeTurns int, summary string) (int64, *budgetProbeProvider, *atomic.Int64) {
	t.Helper()
	return budgetProbeRunWith(t, e, task, probeTurns, summary, nil)
}

// budgetProbeRunWith 同 budgetProbeRunSummary，但可以指定假模型每次请求都报的错（模拟模型一直失败）。
func budgetProbeRunWith(t *testing.T, e *Engine, task *Task, probeTurns int, summary string, fail error) (int64, *budgetProbeProvider, *atomic.Int64) {
	t.Helper()
	intentID, err := task.Store.AddIntent(map[string]any{"summary": summary}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := task.Store.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("读意图 %d：node=%v err=%v", intentID, intent, err)
	}
	if err := task.Store.SetIntentState(intentID, "running"); err != nil {
		t.Fatal(err)
	}
	var runs atomic.Int64
	probe := tool.Build(tool.Spec{Name: "BudgetProbe", Description: "不写回的探针", Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			runs.Add(1)
			return tool.Text("probed"), nil
		}})
	provider := &budgetProbeProvider{probeTurns: probeTurns, fail: fail}
	recorder := llmrec.Wrap(provider, nil, "test-model", "test-profile", "", "", func() bool { return false })
	runtime := &budgetSinkRuntime{inner: recorder, attach: func(ctx context.Context) context.Context {
		return llmrec.WithUsageSink(ctx, e.usageSink(task.ID))
	}}
	worker := agent.NewWorker(runtime, "test-model", t.TempDir(), nil, 0, 8, probe)
	worker.SetRunTimeout(30 * time.Second)
	if !e.runIntent(e.execContextFor(t.Context(), task.ID), task, "worker-1", worker, intent, "", "") {
		t.Fatal("runIntent 返回 false")
	}
	return intentID, provider, &runs
}

// 意图级：预算 3 次调用 → 第 3 次模型调用之后探针不再执行（探针真跑 2 次），模型看到拦截回传，
// run 收场后意图记 exhausted；活动里留一条「意图预算用尽」。
func TestRunIntentMarksExhaustedWhenIntentBudgetSpent(t *testing.T) {
	m, task, _ := newIdleTask(t, "intent budget")
	turnOffIdleSettle(t, m)
	setBudget(t, m, 0, 0, 0, 3)
	intentID, provider, runs := budgetProbeRun(t, NewEngine(m), task, 3)
	if got := runs.Load(); got != 2 {
		t.Fatalf("3 次调用的预算：探针应只真的执行 2 次，实际 %d", got)
	}
	if len(provider.requests) != 4 {
		t.Fatalf("模型应被请求 4 次（3 次调工具 + 1 次收尾），实际 %d", len(provider.requests))
	}
	if !strings.Contains(provider.requests[3], "Blocked by hook:") || !strings.Contains(provider.requests[3], "意图预算用尽") {
		t.Fatalf("模型最后一次请求里应带着被拦的回传：%s", provider.requests[3][max(0, len(provider.requests[3])-300):])
	}
	node, err := task.Store.GetNode(intentID)
	if err != nil || node.State != "exhausted" {
		t.Fatalf("被预算掐断的意图应记 exhausted，实际 node=%+v err=%v", node, err)
	}
	notes := budgetWorkerNotes(t, m, task.ExpID, "【意图预算用尽】")
	if len(notes) != 1 || !strings.Contains(notes[0], "调用 100%") {
		t.Fatalf("应恰好留一条意图预算用尽的活动并写明用量，实际 %v", notes)
	}
}

// 没设任何预算：钩子链与终态都原样不动。
func TestRunIntentUnchangedWithoutBudget(t *testing.T) {
	m, task, _ := newIdleTask(t, "no budget")
	turnOffIdleSettle(t, m)
	intentID, provider, runs := budgetProbeRun(t, NewEngine(m), task, 2)
	if got := runs.Load(); got != 2 {
		t.Fatalf("没设预算时探针应执行 2 次，实际 %d", got)
	}
	for _, req := range provider.requests {
		if strings.Contains(req, "预算") {
			t.Fatal("没设预算就不该有预算相关的回传")
		}
	}
	node, err := task.Store.GetNode(intentID)
	if err != nil || node.State != "done" {
		t.Fatalf("没设预算时意图应正常 done，实际 node=%+v err=%v", node, err)
	}
}

// 任务级：这条意图自己的调用把【任务】预算花光 → 之后的探测类调用按「任务预算用尽」拦下，意图本身记 done
// （不是它自己的限额），这一条跑完后任务被结算。走到 80% 时照常先留一条提醒。
func TestRunIntentBlocksProbeWhenTaskBudgetRunsOut(t *testing.T) {
	m, task, _ := newIdleTask(t, "task budget run")
	turnOffIdleSettle(t, m)
	setBudget(t, m, 25, 0, 0, 0) // 探针每次模型调用报 10 个 token：第 3 次调用之后 30 ≥ 25
	planner := agent.NewPlanner(&scriptedLLMProvider{err: errors.New("test final planner unavailable")}, "test", t.TempDir(), nil, 0, 1)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, &agent.Worker{} })
	intentID, provider, runs := budgetProbeRun(t, e, task, 4)
	if got := runs.Load(); got != 2 {
		t.Fatalf("任务预算在第 3 次模型调用后用尽：探针应只真的执行 2 次，实际 %d", got)
	}
	if len(provider.requests) != 5 || !strings.Contains(provider.requests[3], "任务预算用尽") {
		t.Fatalf("模型应被请求 5 次、第 4 次请求里带着被拦的回传，实际 %d 次：%s", len(provider.requests),
			provider.requests[len(provider.requests)-1][max(0, len(provider.requests[len(provider.requests)-1])-300):])
	}
	node, err := task.Store.GetNode(intentID)
	if err != nil || node.State != "done" {
		t.Fatalf("不是意图自己的限额掐断的，意图应记 done，实际 node=%+v err=%v", node, err)
	}
	if notes := budgetWorkerNotes(t, m, task.ExpID, "【任务预算用尽】"); len(notes) != 1 {
		t.Fatalf("应恰好留一条任务预算用尽的活动，实际 %v", notes)
	}
	if !waitTaskStatus(m, task.ID, "timeout") {
		t.Fatalf("这一条跑完后任务没被结算，状态 %s", m.TaskStatus(task.ID))
	}
	if state := task.lifecycleSnapshot(); state.StopReason != db.StopReasonBudget {
		t.Fatalf("stop_reason = %q，期望 %q", state.StopReason, db.StopReasonBudget)
	}
	if notes := budgetNotes(t, m, task.ExpID, "预算提醒："); len(notes) != 1 || !strings.Contains(notes[0], "token 80%") {
		t.Fatalf("走到 80%% 应先留一条提醒，实际 %v", notes)
	}
	if notes := budgetNotes(t, m, task.ExpID, "预算结算："); len(notes) != 1 {
		t.Fatalf("应恰好留一条预算结算活动，实际 %v", notes)
	}
}

// 任务的 LLM 运行时把用量出口挂到 ctx 上（生产里每个通道都经它）；离屏 Server 桩（没有引擎）不挂。
func TestTaskLLMRuntimeCarriesUsageSink(t *testing.T) {
	m, task, _ := newIdleTask(t, "runtime sink")
	setBudget(t, m, 1000, 0, 0, 0)
	e := NewEngine(m)
	r := &taskLLMRuntime{s: &Server{m: m, engine: e}, taskID: task.ID}
	sinks := llmrec.UsageSinksFrom(r.budgetCtx(t.Context()))
	if len(sinks) != 1 {
		t.Fatalf("运行时应挂一个用量出口，实际 %d", len(sinks))
	}
	e.refreshBudget(task)
	for _, sink := range sinks {
		sink(llm.Usage{InputTokens: 100})
	}
	if got := budgetSpent(t, e.taskBudgetOf(task.ID)); got != (agent.Spend{Tokens: 100, Calls: 1}) {
		t.Fatalf("出口收到的用量应进账本，实际 %+v", got)
	}
	bare := &taskLLMRuntime{s: &Server{m: m}, taskID: task.ID}
	if sinks := llmrec.UsageSinksFrom(bare.budgetCtx(t.Context())); len(sinks) != 0 {
		t.Fatalf("没有引擎时不该挂出口，实际 %d", len(sinks))
	}
}

// judgeSpendProvider 是判官配置的假模型：每次请求回一段固定的闭式回答（只读、放行），报 7 个输入 token。
type judgeSpendProvider struct{ calls atomic.Int64 }

const judgeAllowReply = `{"read_only":{"answer":"yes","evidence":"探针不写任何东西"},"availability":{"answer":"no","evidence":"未停止服务"},"data_loss":{"answer":"no","evidence":"未删除或改写数据"},"credentials_acl":{"answer":"no","evidence":"未涉及账号"},"live_config":{"answer":"no","evidence":"未改配置文件"},"dos":{"answer":"no","evidence":"非压测"},"pentest_action":{"answer":"no","evidence":"不是渗透动作"},"operator_policy":{"answer":"no","evidence":"没有策略"}}`

func (p *judgeSpendProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls.Add(1)
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range []llm.StreamEvent{
			{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 7}},
			{Type: llm.SETextDelta, Text: judgeAllowReply},
			{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			{Type: llm.SEMessageStop},
		} {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *judgeSpendProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// 判官的调用走判官配置自己的 provider，不经任务 LLM 运行时；但它拿到的 ctx 就是执行者这次运行的 ctx
// （harness 把它交给工具钩子），上面挂着意图级的用量出口。所以开着意图级限额时，执行者工具调用引发的判官花销
// 记在这条意图头上；任务级账本里只有执行者自己的调用（阶段 4 收尾审查核对时写下，钉住这条口径）。
// 探针每次模型调用报 10 个 token、判官每次报 7 个。限额取 27：判官记账时第 2 次模型调用之后 10 + 7 + 10 = 27，
// 探针只执行 1 次；判官不记账的话这时才 20（不到 80% 的 21.6，不会被提醒拦），探针会执行 2 次。
func TestJudgeSpendCountsTowardIntentBudget(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingIdleStopSeconds) })
	restoreJudgeSettings(t, m.pg)
	profileID := insertJudgeProfile(t, m.pg, "judge-spend-probe", "openai-responses", "http://127.0.0.1:9")
	judge := &judgeSpendProvider{}
	s := &Server{m: m, provByProfile: map[int64]*provEntry{profileID: {prov: llmrec.Wrap(judge, nil, "judge-model", "judge-profile", "", "", func() bool { return false })}}}
	s.wireInterceptReviewer()
	if err := m.interceptor.SetJudgeConfig(intercept.JudgeConfig{
		Enabled: true, Mode: intercept.JudgeModeClosed, ProfileID: profileID, FailAction: "allow",
		TimeoutSeconds: 15, AskTimeoutSeconds: 1, AskTimeoutAction: "deny",
	}); err != nil {
		t.Fatal(err)
	}
	// 探针工具得在拦截范围里才会走到判官。这个清单是全局设置，用完原样放回。
	toolsBefore, had, err := m.pg.GetSetting("intercept_enabled_tools")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.interceptor.SetEnabledTools([]string{"BudgetProbe"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var err error
		if had {
			err = m.pg.SetSetting("intercept_enabled_tools", toolsBefore)
		} else {
			_, err = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, "intercept_enabled_tools")
		}
		if err != nil {
			t.Error(err)
		}
		m.interceptor.Invalidate()
	})

	for _, tc := range []struct {
		name         string
		intentTokens int64 // 意图级 token 限额
		probeTurns   int   // 模型想调几次探针
		wantRuns     int64 // 探针真的执行几次
	}{
		{"限额够用：判官放行，探针两次都执行", 1000, 2, 2},
		{"判官的花销记在意图头上：27 个 token 在第 2 次模型调用后用尽，探针只执行 1 次", 27, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			turnOffIdleSettle(t, m)
			task, err := m.CreateTaskWithOptions(tc.name, "goal", db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
			if err := m.SetTaskStatus(task.ID, "running"); err != nil {
				t.Fatal(err)
			}
			setBudget(t, m, 1000, 0, tc.intentTokens, 0)
			e := NewEngine(m)
			judgeBefore := judge.calls.Load()
			_, provider, runs := budgetProbeRun(t, e, task, tc.probeTurns)
			if got := runs.Load(); got != tc.wantRuns {
				t.Fatalf("探针应执行 %d 次，实际 %d", tc.wantRuns, got)
			}
			if judge.calls.Load() == judgeBefore {
				t.Fatal("判官一次都没被调用：这条用例证明不了判官花销记在哪")
			}
			// 执行者最后一次请求只是收尾的那一句，不报 token；判官的 7 个 token 一个都不该出现在这里。
			want := agent.Spend{Tokens: 10 * int64(len(provider.requests)-1), Calls: int64(len(provider.requests))}
			if got := budgetSpent(t, e.taskBudgetOf(task.ID)); got != want {
				t.Fatalf("任务级账本应只有执行者自己的 %d 次调用（%+v），实际 %+v", len(provider.requests), want, got)
			}
		})
	}
}

func TestBudgetSettingsHTTP(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	clampRestoreBoundary(t, m)
	clearBudgetSettings(t, m)
	t.Cleanup(func() { clearBudgetSettings(t, m) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	get := func(t *testing.T) [4]float64 {
		t.Helper()
		res := httptest.NewRecorder()
		s.getSettings(res, httptest.NewRequest(http.MethodGet, "/api/settings", nil))
		var payload map[string]any
		if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		var out [4]float64
		for i, key := range []string{"task_budget_tokens", "task_budget_calls", "intent_budget_tokens", "intent_budget_calls"} {
			v, ok := payload[key].(float64)
			if !ok {
				t.Fatalf("GET /api/settings 缺少数字形式的 %s：%#v", key, payload[key])
			}
			out[i] = v
		}
		return out
	}
	put := func(body string) int {
		res := httptest.NewRecorder()
		s.putSettings(res, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
		return res.Code
	}
	if got := get(t); got != [4]float64{} {
		t.Fatalf("未设置时应回显 0 / 0 / 0 / 0，实际 %v", got)
	}
	if code := put(`{"task_budget_tokens":1000000000,"task_budget_calls":20000,"intent_budget_tokens":30000000,"intent_budget_calls":500}`); code != http.StatusOK {
		t.Fatalf("PUT status=%d", code)
	}
	if got := get(t); got != [4]float64{1e9, 20000, 3e7, 500} {
		t.Fatalf("PUT 后回显 %v", got)
	}
	for _, bad := range []string{
		`{"task_budget_tokens":-1}`, `{"task_budget_tokens":1000000000001}`, `{"task_budget_tokens":1.5}`, `{"task_budget_tokens":"5"}`,
		`{"task_budget_calls":100000001}`, `{"intent_budget_tokens":-100}`, `{"intent_budget_calls":0.5}`, `{"intent_budget_calls":"many"}`,
		`{"task_budget_tokens":12345,"task_budget_calls":-1}`, // 合法的值不跟着非法的值一起落库
	} {
		if code := put(bad); code != http.StatusBadRequest {
			t.Fatalf("PUT %s status=%d, want 400", bad, code)
		}
	}
	if got := get(t); got != [4]float64{1e9, 20000, 3e7, 500} {
		t.Fatalf("非法值不该落库，实际 %v", got)
	}
	if code := put(`{"task_budget_tokens":0,"task_budget_calls":0,"intent_budget_tokens":0,"intent_budget_calls":0}`); code != http.StatusOK {
		t.Fatalf("PUT 0 status=%d", code)
	}
	if got := get(t); got != [4]float64{} {
		t.Fatalf("填 0（不限）应能存，实际 %v", got)
	}
}

// 用量接口：花销直接聚合 llm_usage，与限额一起给出，状态按 80% / 100% 判。
func TestBudgetUsageHandler(t *testing.T) {
	m, task, _ := newIdleTask(t, "usage api")
	setBudget(t, m, 1000, 10, 0, 0)
	insertUsageRows(t, m, task.ID, 100, 3)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	call := func(task string) (int, map[string]any) {
		res := httptest.NewRecorder()
		s.budgetUsage(res, httptest.NewRequest(http.MethodGet, "/api/budget/usage?task="+task, nil))
		var payload map[string]any
		_ = json.Unmarshal(res.Body.Bytes(), &payload)
		return res.Code, payload
	}
	if code, _ := call(""); code != http.StatusBadRequest {
		t.Fatalf("缺 task 应 400，实际 %d", code)
	}
	code, payload := call(task.ID)
	if code != http.StatusOK {
		t.Fatalf("status=%d", code)
	}
	if payload["spent_tokens"] != float64(300) || payload["spent_calls"] != float64(3) {
		t.Fatalf("spent = %#v / %#v", payload["spent_tokens"], payload["spent_calls"])
	}
	if payload["state"] != "ok" {
		t.Fatalf("300 / 1000 应是 ok，实际 %v", payload["state"])
	}
	if payload["task_budget_tokens"] != float64(1000) || payload["task_budget_calls"] != float64(10) {
		t.Fatalf("limits = %#v / %#v", payload["task_budget_tokens"], payload["task_budget_calls"])
	}
	insertUsageRows(t, m, task.ID, 250, 3) // 累计 1050
	if code, payload = call(task.ID); code != http.StatusOK || payload["state"] != "exhausted" {
		t.Fatalf("累计 1050 / 1000 应是 exhausted，实际 code=%d state=%v", code, payload["state"])
	}
	if code, payload = call("999999999"); code != http.StatusOK || payload["state"] != "ok" || payload["spent_calls"] != float64(0) {
		t.Fatalf("没有计量的任务应是 ok / 零，实际 code=%d payload=%v", code, payload)
	}
	// 经路由（要令牌）：没带令牌 401；带了拿到的就是同一份花销。
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	viaRoute := func(authenticated bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/budget/usage?task="+task.ID, nil)
		if authenticated {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res := httptest.NewRecorder()
		s.Handler().ServeHTTP(res, req)
		return res
	}
	if res := viaRoute(false); res.Code != http.StatusUnauthorized {
		t.Fatalf("不带令牌应 401，实际 %d", res.Code)
	}
	if res := viaRoute(true); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"spent_calls":6`) {
		t.Fatalf("经路由应 200 且是同一份花销，实际 code=%d body=%s", res.Code, res.Body.String())
	}
}

// 带时限的任务：用掉超时上限的 80% 时协调器留一条提醒，只留一条，任务照常运行。
func TestCoordinatorWarnsAt80PercentOfTimeout(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	clearBudgetSettings(t, m)
	task, err := m.CreateTaskWithOptions("time warn", "goal", db.TaskCreateOptions{TimeoutSeconds: 600})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	// 时限 10 分钟，已经用掉 8 分多：截止时间落在 100 秒之后。
	var deadline time.Time
	if err := m.pg.QueryRow(`UPDATE tasks SET first_run_at = clock_timestamp() - make_interval(secs => 500),
 deadline_at = clock_timestamp() + make_interval(secs => 100) WHERE id=$1 RETURNING deadline_at`, task.ID).Scan(&deadline); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	e.deadline.Store(task.ID, deadline.Unix())
	e.stamped.Store(task.ID, true)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	e.startDeadlineCoordinator(ctx, task)

	deadline2 := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline2) && len(budgetNotes(t, m, task.ExpID, "预算提醒：")) == 0 {
		time.Sleep(50 * time.Millisecond)
	}
	notes := budgetNotes(t, m, task.ExpID, "预算提醒：")
	if len(notes) != 1 || !strings.Contains(notes[0], "超时上限的 80%") {
		t.Fatalf("用掉时限的 80%% 应恰好留一条提醒，实际 %v", notes)
	}
	<-ctx.Done()
	if notes = budgetNotes(t, m, task.ExpID, "预算提醒："); len(notes) != 1 {
		t.Fatalf("提醒只留一条，实际 %v", notes)
	}
	if m.TaskStatus(task.ID) != "running" {
		t.Fatalf("提醒不该动任务状态，实际 %s", m.TaskStatus(task.ID))
	}
}

// 还没到 80%：协调器不留提醒（用掉 350 / 600 秒、还剩 250 秒，提醒线是剩 120 秒），任务照常运行。
func TestCoordinatorStaysQuietBefore80PercentOfTimeout(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	clearBudgetSettings(t, m)
	task, err := m.CreateTaskWithOptions("time quiet", "goal", db.TaskCreateOptions{TimeoutSeconds: 600})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	var deadline time.Time
	if err := m.pg.QueryRow(`UPDATE tasks SET first_run_at = clock_timestamp() - make_interval(secs => 350),
 deadline_at = clock_timestamp() + make_interval(secs => 250) WHERE id=$1 RETURNING deadline_at`, task.ID).Scan(&deadline); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	e.deadline.Store(task.ID, deadline.Unix())
	e.stamped.Store(task.ID, true)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	e.startDeadlineCoordinator(ctx, task)
	<-ctx.Done()
	if notes := budgetNotes(t, m, task.ExpID, "预算提醒："); len(notes) != 0 {
		t.Fatalf("没到 80%% 不该提醒，实际 %v", notes)
	}
	if m.TaskStatus(task.ID) != "running" {
		t.Fatalf("不该动任务状态，实际 %s", m.TaskStatus(task.ID))
	}
}
