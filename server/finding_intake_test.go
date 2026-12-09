package server

import (
	"context"
	"errors"
	"iter"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// intakeReplyProvider 按预置顺序回放裁决输出（每次 Stream 消费一条），用来驱动
// autoIntakeFinding 的完整链路：解析、needs_review 映射、假点候选、自动深挖。
type intakeReplyProvider struct {
	mu      sync.Mutex
	replies []string
	calls   int
}

func (p *intakeReplyProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.mu.Lock()
		idx := p.calls
		p.calls++
		var reply string
		if idx < len(p.replies) {
			reply = p.replies[idx]
		}
		p.mu.Unlock()
		if reply != "" {
			yield(llm.StreamEvent{Type: llm.SETextDelta, Text: reply}, nil)
		}
	}
}

func (p *intakeReplyProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

func (p *intakeReplyProvider) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

// intakeTestServer 造一个只连隔离库、带假模型通道的 Server，并建一个任务 + 一条
// high 级 finding。规则写到任务级（任务级优先，空则全局）。
func intakeTestServer(t *testing.T, replies ...string) (*Server, *db.DBFinding, *intakeReplyProvider) {
	t.Helper()
	m := newTestManager(t, t.TempDir())
	task, err := m.CreateTask("intake 状态机测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(tid) })
	if err := m.pg.SetTaskSrcRules(tid, "只收录有实际影响的漏洞"); err != nil {
		t.Fatal(err)
	}
	es := m.pg.Exploration(task.ExpID)
	nodeID, err := es.AddNode(db.KindFinding, map[string]any{"summary": "x", "name": "SQL注入"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := m.pg.AddFinding(tid, nodeID, "SQL注入", "SQL注入", "high", "摘要", "证据", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f, err := m.pg.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v %v", f, err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM finding_events WHERE finding_id=$1`, fid)
		_, _ = m.pg.Exec(`DELETE FROM finding_fp_candidates WHERE finding_id=$1`, fid)
	})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	prov := &intakeReplyProvider{replies: replies}
	// 引擎用空桩：eligible+high 会触发自动深挖，这里只验证裁决落点，
	// 不真起 planner/worker 循环。
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		return new(agent.Planner), new(agent.Worker)
	})
	s := &Server{m: m, ctx: ctx, engine: e, intakeSem: make(chan struct{}, 3),
		engineRun: func(context.Context, *Task) {}, llmOn: true, llmProv: prov}
	return s, f, prov
}

// 解析失败落 needs_review（用户可见、可重试），不是静默留在 unevaluated。
func TestRunAutoIntakeParseFailureLandsNeedsReview(t *testing.T) {
	s, f, prov := intakeTestServer(t, "这不是 JSON")
	s.runAutoIntake(f.ID)
	if prov.callCount() == 0 {
		t.Fatal("裁决没有调用模型")
	}
	got, err := s.m.pg.GetFinding(f.ID)
	if err != nil || got == nil {
		t.Fatal(err)
	}
	if got.IntakeStatus != db.IntakeNeedsReview {
		t.Fatalf("解析失败应落 needs_review，实际 %q", got.IntakeStatus)
	}
	if !strings.Contains(got.IntakeReason, "解析失败") {
		t.Fatalf("needs_review 原因应说明解析失败，实际 %q", got.IntakeReason)
	}
}

// auto_intake_review=false 时不裁决（一次模型调用都不发）。
func TestRunAutoIntakeRespectsReviewSwitch(t *testing.T) {
	s, f, prov := intakeTestServer(t, `{"intake_status":"eligible","reason":"ok"}`)
	snap := captureSettings(t, s.m.pg, "auto_intake_review")
	t.Cleanup(func() { snap.restore(t) })
	if err := s.m.pg.SetSetting("auto_intake_review", "false"); err != nil {
		t.Fatal(err)
	}
	s.runAutoIntake(f.ID)
	if prov.callCount() != 0 {
		t.Fatalf("开关关闭时不应调用模型，实际 %d 次", prov.callCount())
	}
	got, _ := s.m.pg.GetFinding(f.ID)
	if got == nil || got.IntakeStatus != db.IntakeUnevaluated {
		t.Fatalf("开关关闭时应保持 unevaluated，实际 %+v", got)
	}
}

// 无收录规则（任务级与全局都没有）时不做裁决，保持 unevaluated。
func TestRunAutoIntakeSkipsWithoutRules(t *testing.T) {
	s, f, prov := intakeTestServer(t, `{"intake_status":"eligible","reason":"ok"}`)
	tid := *f.TaskID
	if err := s.m.pg.SetTaskSrcRules(tid, ""); err != nil {
		t.Fatal(err)
	}
	snap := captureSettings(t, s.m.pg, "src_intake_rules")
	t.Cleanup(func() { snap.restore(t) })
	if _, err := s.m.pg.Exec(`DELETE FROM settings WHERE key='src_intake_rules'`); err != nil {
		t.Fatal(err)
	}
	s.runAutoIntake(f.ID)
	if prov.callCount() != 0 {
		t.Fatalf("没有收录规则时不应调用模型，实际 %d 次", prov.callCount())
	}
	got, _ := s.m.pg.GetFinding(f.ID)
	if got == nil || got.IntakeStatus != db.IntakeUnevaluated {
		t.Fatalf("没有收录规则时应保持 unevaluated，实际 %+v", got)
	}
}

// provider 三级回退：planner 绑定缺失 → 任务链当前激活 profile → 全局。
// 这里让 planner 无绑定、任务链激活一个预置的 profile provider、全局也配了一个，
// 断言裁决走的是任务链那一个（不是全局）。
func TestRunAutoIntakeFallsBackToTaskChainProvider(t *testing.T) {
	s, f, globalProv := intakeTestServer(t, "")
	// 共享隔离库里可能残留上一轮崩溃留下的 planner 绑定：先显式清一次，
	// 否则这条用例会因「planner 有绑定」直接走绑定而假红。
	if err := s.m.pg.SetAgentLLMProfile("planner", nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.SetAgentLLMProfile("planner", nil) })
	tid := *f.TaskID
	chainProv := &intakeReplyProvider{replies: []string{`{"intake_status":"eligible","reason":"影响成立"}`}}
	// 任务链：建一个真实 profile，把 provider 缓存预置成假模型。
	pid, err := s.m.pg.SaveProfile(&db.LLMProfile{Name: "intake-chain", Format: "openai", Model: "m", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.DeleteProfile(pid) })
	if _, err := s.m.ReplaceTaskLLMProfiles(strconv.FormatInt(tid, 10), []int64{pid}, pid); err != nil {
		t.Fatal(err)
	}
	s.provByProfile = map[int64]*provEntry{pid: {prov: chainProv}}
	s.provCacheGen = 0

	s.runAutoIntake(f.ID)
	if chainProv.callCount() == 0 {
		t.Fatalf("planner 无绑定时应回退到任务链 provider，实际任务链调用 %d 次（全局 %d 次）",
			chainProv.callCount(), globalProv.callCount())
	}
	if globalProv.callCount() != 0 {
		t.Fatalf("任务链可用时不应落到全局 provider，实际全局调用 %d 次", globalProv.callCount())
	}
	got, _ := s.m.pg.GetFinding(f.ID)
	if got == nil || got.IntakeStatus != db.IntakeEligible {
		t.Fatalf("裁决应落 eligible，实际 %+v", got)
	}
}

// planner 有显式绑定 profile 时走绑定，优先于任务链与全局。
func TestRunAutoIntakePrefersPlannerBinding(t *testing.T) {
	s, f, globalProv := intakeTestServer(t, "")
	boundProv := &intakeReplyProvider{replies: []string{`{"intake_status":"rejected","reason":"无敏感数据证明"}`}}
	pid, err := s.m.pg.SaveProfile(&db.LLMProfile{Name: "intake-planner", Format: "openai", Model: "m", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.DeleteProfile(pid) })
	if err := s.m.pg.SetAgentLLMProfile("planner", &pid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.SetAgentLLMProfile("planner", nil) })
	s.provByProfile = map[int64]*provEntry{pid: {prov: boundProv}}

	s.runAutoIntake(f.ID)
	if boundProv.callCount() == 0 {
		t.Fatalf("planner 绑定应优先使用，实际绑定调用 %d 次（全局 %d 次）",
			boundProv.callCount(), globalProv.callCount())
	}
	if globalProv.callCount() != 0 {
		t.Fatalf("planner 有绑定时不应落到全局，实际全局调用 %d 次", globalProv.callCount())
	}
	got, _ := s.m.pg.GetFinding(f.ID)
	if got == nil || got.IntakeStatus != db.IntakeRejected {
		t.Fatalf("裁决应落 rejected，实际 %+v", got)
	}
	// rejected 且理由命中假点模式（"无敏感数据"）→ 登记假点候选。
	var candidates int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM finding_fp_candidates WHERE finding_id=$1`, f.ID).Scan(&candidates); err != nil {
		t.Fatal(err)
	}
	if candidates != 1 {
		t.Fatalf("rejected 且理由命中假点模式时应登记 1 条候选，实际 %d", candidates)
	}
}

// LLM 通道错误（不是解析失败）保留 unevaluated，不写误导性状态。
func TestRunAutoIntakeChannelErrorKeepsUnevaluated(t *testing.T) {
	s, f, _ := intakeTestServer(t, "")
	s.llmProv = &scriptedLLMProvider{err: errors.New("upstream 502")}
	s.runAutoIntake(f.ID)
	got, _ := s.m.pg.GetFinding(f.ID)
	if got == nil || got.IntakeStatus != db.IntakeUnevaluated {
		t.Fatalf("通道错误应保持 unevaluated，实际 %+v", got)
	}
}
