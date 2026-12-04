package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/taskprofile"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// 本文件钉住「挂了档位但快照读不到」这条失效关闭语义（评审 28/29/30/31/32/46/48）：
// 共同前提是「profile 列非空 + 快照损坏 + 进程里没有该任务的最后一次快照」。
//
// 破坏快照与清缓存都只动本用例自建的行/键，能在同一个 artex_test 库反复跑。

// failOpenServer 包一个只带 engine 的 Server：用于 occupiesConcurrencySlot 这类
// Server 方法上的断言，不启调度器。
//
// 三张 trigger 表必须和 server.New 一样初始化：恢复路径里的 go newScheduler(s).Run(s.ctx)
// 会在 tick 落到测试窗口时调 StartTriggeredRun，而它直接写 triggerCfg/triggerQ，随后
// pumpLocked 还要写 triggerActive——对 nil map 写会 panic（server/conversations.go:806/807/840）。
// 隔离库是共享的，有启用的 on_tool_call 触发器就能踩到这条路。
func failOpenServer(m *Manager, e *Engine) *Server {
	return &Server{m: m, engine: e, ctx: context.Background(),
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		taskAgents:    map[string]*taskAgentBundle{},
		triggerQ:      map[string][]triggeredRun{},
		triggerActive: map[string]int{},
		triggerCfg:    map[string]triggerBehavior{}}
}

// breakProfileSnapshot 把任务的快照弄成不可解析，并清掉进程级缓存。
func breakProfileSnapshot(t *testing.T, m *Manager, task *Task) {
	t.Helper()
	if _, err := m.pg.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatalf("破坏快照: %v", err)
	}
	lastProfileRuntime.Delete(task.ID)
}

// TestProfileRuntimeCacheFallbackRequiresSameProfileKey（评审 30）：换到更严的档
// （general→redteam）后快照损坏，不许回落到缓存里的旧档。缓存只能在同一档位上兜底。
func TestProfileRuntimeCacheFallbackRequiresSameProfileKey(t *testing.T) {
	m := profileContextTestManager(t)
	task := newProfileContextTask(t, m, nil, "general", "standard")
	first, err := profileRuntimeForTask(m.pg, task)
	if err != nil || first == nil {
		t.Fatalf("预热缓存: pr=%+v err=%v", first, err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET profile='redteam', profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	pr, err := profileRuntimeForTask(m.pg, task)
	if err == nil {
		t.Fatalf("换到更严的档且快照损坏时回落到缓存里的 %q，违反「换档不会变宽」", pr.Key)
	}
	if pr != nil {
		t.Fatalf("读不到当前档位时不该给出 Runtime: %+v", pr)
	}
}

// TestProfileRuntimeRunRefusalParksTaskAndEmitsActivity（评审 29/46）：拒绝启动不许
// 静默，也不许继续占并发槽；要落成可恢复的暂停形态，并在任务活动里留下一条可读说明。
func TestProfileRuntimeRunRefusalParksTaskAndEmitsActivity(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		return new(agent.Planner), new(agent.Worker)
	})
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	breakProfileSnapshot(t, m, task)

	s := failOpenServer(m, e)
	// 前置：LLM 可解析时，这个任务本来会占一个并发槽（评审说的「占槽」就是这条）。
	if !s.occupiesConcurrencySlot(task) {
		t.Fatal("前置不成立：ReadyFor 为真、未暂停的任务本应占用一个并发槽")
	}

	e.Run(context.Background(), task)

	if e.Started(task.ID) {
		t.Fatal("快照读不到的任务仍被启动")
	}
	if s.occupiesConcurrencySlot(task) {
		t.Fatal("被拒绝启动的任务仍占着并发槽")
	}
	if !e.IsPaused(task.ID) || !task.lifecycleSnapshot().Paused {
		t.Fatalf("拒绝启动未落成可恢复的暂停形态：enginePaused=%v lifecyclePaused=%v",
			e.IsPaused(task.ID), task.lifecycleSnapshot().Paused)
	}
	acts, _, err := task.Store.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatalf("读取活动: %v", err)
	}
	found := false
	for _, a := range acts {
		if strings.Contains(a.Summary, "未启动") && strings.Contains(a.Summary, "档位") {
			found = true
		}
	}
	if !found {
		t.Fatalf("拒绝启动没有留下用户可见的活动记录: %+v", acts)
	}

	// started 标记照旧撤回：快照修好以后点继续还能再启动。resolver 保持恒 nil，重启后的
	// loop 只空转、不触发 LLM。
	if _, err := m.pg.Exec(`UPDATE tasks SET profile_snapshot=$2::jsonb WHERE id=$1`, task.ID, mustProfileSnapshotJSON(t, "redteam")); err != nil {
		t.Fatalf("修好快照: %v", err)
	}
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	e.Resume(task) // 用户点「继续」：清暂停屏障
	e.Run(context.Background(), task)
	if !e.Started(task.ID) {
		t.Fatal("快照修好以后任务仍起不来（started 标记或暂停屏障没撤回）")
	}
}

// mustProfileSnapshotJSON 从内嵌档位定义生成一份合法快照信封，供「修好快照」用。
func mustProfileSnapshotJSON(t *testing.T, key string) string {
	t.Helper()
	def, err := taskprofile.Load(key)
	if err != nil {
		t.Fatalf("加载内嵌档位 %q: %v", key, err)
	}
	raw, err := db.MarshalProfileSnapshot(def)
	if err != nil {
		t.Fatalf("生成快照: %v", err)
	}
	return string(raw)
}

// TestProfileRefusalSurvivesResumeAdmissionPath（评审 29 的收尾面）：从队列出队/恢复
// 走 startAdmittedTask 的 resume 分支，它在 Run 之后会 Resume；被档位判点拒绝的任务
// 不能被这一步重新唤醒（否则 UI 显示 running、下一次唤醒还去跑无档位的一轮）。
func TestProfileRefusalSurvivesResumeAdmissionPath(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		return new(agent.Planner), new(agent.Worker)
	})
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	breakProfileSnapshot(t, m, task)
	s := failOpenServer(m, e)

	s.startAdmittedTask(task, "resume")

	if !e.IsPaused(task.ID) || !task.lifecycleSnapshot().Paused {
		t.Fatalf("恢复路径撤掉了拒绝启动装的暂停屏障: engine=%v lifecycle=%v",
			e.IsPaused(task.ID), task.lifecycleSnapshot().Paused)
	}
	if s.occupiesConcurrencySlot(task) {
		t.Fatal("被拒任务在恢复路径上又占回了并发槽")
	}
}

// TestCreateGoalsAbortsBeforeModelCallOnBrokenSnapshot（评审 49）：第 0 轮目标拆解跑在
// Engine.Run 的严格判点之前；快照损坏时必须在这一步就中止——不发起模型调用、不写 goal。
func TestCreateGoalsAbortsBeforeModelCallOnBrokenSnapshot(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	breakProfileSnapshot(t, m, task)
	s := failOpenServer(m, e)

	before := len(mustGoalNodes(t, task))
	specs, err := s.createGoals(context.Background(), task, nil)
	if err == nil {
		t.Fatalf("快照读不到时目标拆解仍继续跑了，产出 %d 条目标", len(specs))
	}
	if specs != nil {
		t.Fatalf("被拒绝的拆解不该产出目标: %+v", specs)
	}
	if got := len(mustGoalNodes(t, task)); got != before {
		t.Fatalf("被拒绝的拆解仍写了 goal 节点: before=%d after=%d", before, got)
	}
	if n := e.ActiveLLMCalls(task.ID); n != 0 {
		t.Fatalf("被拒绝的拆解仍发起了模型调用: ActiveLLMCalls=%d", n)
	}

	// startTaskEngine 同样必须中止，并把「未启动」落成持久暂停 + 可读活动。
	s.ctx = context.Background()
	s.startTaskEngine(task)
	if !task.lifecycleSnapshot().Paused || !e.IsPaused(task.ID) {
		t.Fatalf("第 0 轮被拒后没有落成暂停: lifecycle=%v engine=%v",
			task.lifecycleSnapshot().Paused, e.IsPaused(task.ID))
	}
}

func mustGoalNodes(t *testing.T, task *Task) []*db.Node {
	t.Helper()
	nodes, err := task.Store.ListByKind(db.KindGoal, 100)
	if err != nil {
		t.Fatalf("读取目标节点: %v", err)
	}
	return nodes
}

// TestProfileRuntimeRunAttachesRuntimeToPreRegisteredRuntime（评审 48）：超时协调器
// 先于 Run 建出 taskRuntime（ctx 无 Runtime），Run 装好 Runtime 后必须把它补挂到
// 这个已存在的运行时 ctx 上，planner/worker 不许依赖进程级缓存刚好先写好。
func TestProfileRuntimeRunAttachesRuntimeToPreRegisteredRuntime(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task, err := m.CreateTaskWithOptions("档位运行时上下文", "验证超时协调器先建的运行时也带 Runtime", db.TaskCreateOptions{
		Profile:        "redteam",
		Stance:         "standard",
		TimeoutSeconds: 600,
	})
	if err != nil {
		t.Fatalf("创建任务: %v", err)
	}
	id := task.ID
	t.Cleanup(func() {
		lastProfileRuntime.Delete(id)
		if _, err := m.DeleteTask(id, DeleteTaskOptions{}); err != nil {
			t.Errorf("清理任务 %s: %v", id, err)
		}
	})
	t.Cleanup(func() { e.StopTask(id) })
	if _, err := profileRuntimeForTask(m.pg, task); err != nil {
		t.Fatalf("任务快照应当可读: %v", err)
	}
	// 先建运行时、再清缓存：Run 之后 ctx 上的 Runtime 只可能来自 Run 自己那次装载。
	e.startDeadlineCoordinator(context.Background(), task)
	lastProfileRuntime.Delete(id)
	e.runtimeMu.Lock()
	pre := e.runtimes[id]
	e.runtimeMu.Unlock()
	if pre == nil {
		t.Fatal("前置不成立：超时协调器应当已经建出 taskRuntime")
	}
	if got := taskprofile.RuntimeFrom(pre.ctx); got != nil {
		t.Fatalf("前置不成立：协调器先建的 ctx 不该带 Runtime，got %+v", got)
	}

	e.Run(context.Background(), task)

	e.runtimeMu.Lock()
	rt := e.runtimes[id]
	e.runtimeMu.Unlock()
	if rt == nil {
		t.Fatal("Run 未注册任务 goroutine 组")
	}
	got := taskprofile.RuntimeFrom(rt.ctx)
	if got == nil || got.Key != "redteam" {
		t.Fatalf("已存在的运行时 ctx 没拿到 Runtime（靠缓存兜的）: %+v", got)
	}
}

// TestChatRefusesTurnWhenProfileSnapshotUnreadable（评审 28）：主 agent 的 HTTP 会话
// 入口走的是宽松链，坏快照下会在没有任何 Runtime 的情况下启动；必须回可读错误、不起跑。
func TestChatRefusesTurnWhenProfileSnapshotUnreadable(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	breakProfileSnapshot(t, m, task)

	s := failOpenServer(m, e)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/chat?task="+task.ID, strings.NewReader(`{"message":"帮我看看目标"}`))
	s.chat(w, r)

	if w.Code < 400 {
		t.Fatalf("快照读不到时主 Agent 会话仍被接受：code=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "档位") {
		t.Fatalf("错误响应没有说明原因：%s", w.Body.String())
	}
	acts, _, err := task.Store.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatalf("读取活动: %v", err)
	}
	for _, a := range acts {
		if a.Kind == "tool_use" || a.Kind == "result" {
			t.Fatalf("被拒绝的这一轮仍然跑了 agent: %+v", a)
		}
	}
}

// TestChatAllowsLegacyTaskWithoutProfile（评审 28 的「老任务不受影响」那一半）：
// profile 列为空的老任务不读档位，照旧回规则模式。
func TestChatAllowsLegacyTaskWithoutProfile(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "general", "standard")
	if _, err := m.pg.Exec(`UPDATE tasks SET profile='', profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	lastProfileRuntime.Delete(task.ID)

	s := failOpenServer(m, e)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/chat?task="+task.ID, strings.NewReader(`{"message":"提示 先看登录口"}`))
	s.chat(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"mode":"rule"`) {
		t.Fatalf("老任务被误拦：code=%d body=%s", w.Code, w.Body.String())
	}
}

// TestTriggeredTaskConversationCarriesProfileRuntime（评审 31）：带任务编号的会话
// （触发式运行）起跑前必须装上该任务的档位 Runtime；否则 chat 漏斗上的四处按档判定
// 恒为空操作，红队档的禁用 MCP/技能在会话里照常可见。
func TestTriggeredTaskConversationCarriesProfileRuntime(t *testing.T) {
	m := profileContextTestManager(t)
	m.dir = t.TempDir()
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	s := failOpenServer(m, e)
	const title = "档位会话"
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM conversations WHERE title=$1`, title)
	})
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("收到")}}, "end_turn", llm.Usage{}, nil
	}})

	var seen *taskprofile.Runtime
	oldAugment := agent.ToolAugment
	agent.ToolAugment = func(ctx context.Context, _ string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		seen = taskprofile.RuntimeFrom(ctx)
		return nil, agent.DeferredInfo{}, func() {}
	}
	t.Cleanup(func() { agent.ToolAugment = oldAugment })

	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	s.runTriggeredRun(triggeredRun{agentKey: "worker", title: title, message: "梳理一下当前进度", taskID: taskID})

	if seen == nil || seen.Key != "redteam" {
		t.Fatalf("带任务会话的 ctx 上没有该任务的档位 Runtime: %+v", seen)
	}
	if got := agent.FilterSkillNamesByProfile(seen, []string{"clown-src", "keep-me"}); len(got) != 1 || got[0] != "keep-me" {
		t.Fatalf("红队档禁用技能未被过滤: %v", got)
	}
	if !agent.MCPNameAllowed(seen, "keep-me") || agent.MCPNameAllowed(seen, "burp") {
		t.Fatal("红队档禁用 MCP 未被过滤")
	}
}

// TestTriggeredTaskConversationRefusesBrokenSnapshot（评审 31）：同一条严格判点覆盖
// 触发式会话——快照读不到就不启动这一轮、给出可读错误，不发起模型调用。
func TestTriggeredTaskConversationRefusesBrokenSnapshot(t *testing.T) {
	m := profileContextTestManager(t)
	m.dir = t.TempDir()
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	breakProfileSnapshot(t, m, task)
	s := failOpenServer(m, e)
	const title = "档位会话拒绝"
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM conversations WHERE title=$1`, title)
	})
	calls := 0
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		calls++
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("收到")}}, "end_turn", llm.Usage{}, nil
	}})

	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	s.runTriggeredRun(triggeredRun{agentKey: "worker", title: title, message: "继续", taskID: taskID})

	if calls != 0 {
		t.Fatalf("快照读不到时仍然发起了 %d 次模型调用", calls)
	}
	var convID int64
	if err := m.pg.QueryRow(`SELECT id FROM conversations WHERE title=$1 ORDER BY id DESC LIMIT 1`, title).Scan(&convID); err != nil {
		t.Fatalf("读取会话: %v", err)
	}
	var errCount int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM conversation_activities WHERE conversation_id=$1 AND is_error=true`, convID).Scan(&errCount); err != nil {
		t.Fatalf("读取会话活动: %v", err)
	}
	if errCount == 0 {
		t.Fatal("拒绝启动没有在会话里留下可读错误")
	}
}
