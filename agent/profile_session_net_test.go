package agent

import (
	"context"
	"encoding/json"
	"iter"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/artex/taskprofile"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// 本文件钉住完成标准第 3 项的另一半：SDK 会话层联网工具（WebFetch / web_search /
// deepseek_search / deepseek_fetch）不在 CoreTool 列表里、任何 CoreTool 过滤器都碰不到，
// 四处 agentcore.Options 字面量（worker / planner / mainagent / chat）是唯一能关掉它们的
// 地方。profile_filter_test.go 只测了共享辅助函数 sessionNetToolsFor，四处字面量漏改不会
// 红；这里四条用例各自走真实构造路径（公开入口 Execute / Plan / Chat），用假 provider 抓
// 模型实际收到的工具清单——请求里的 WebFetch / web_search 正是 Options.EnableWebFetch /
// EnableWebSearch 的真值，不经过任何桩。
//
// 两种后端各跑一遍：ddgs 后端下开关是 web_search，deepseek 后端下是两个 deepseek_* 工具
// （agent/worker.go:602 的 `Backend != "deepseek"` 让两者天然互斥），只测一种会把另一条
// 出口留空。

// profileNetRecorderProvider 记录每一次模型请求的工具名，然后正常回一轮 end_turn。
type profileNetRecorderProvider struct {
	mu    sync.Mutex
	calls [][]string
}

func (p *profileNetRecorderProvider) record(req llm.CompletionRequest) {
	names := make([]string, 0, len(req.Tools))
	for _, t := range req.Tools {
		names = append(names, t.Name)
	}
	p.mu.Lock()
	p.calls = append(p.calls, names)
	p.mu.Unlock()
}

// firstTools 返回第一次模型请求的工具名：那是构造函数产出的完整工具表（deferred 只会让
// 之后的请求少几个 schema，不会多）。
func (p *profileNetRecorderProvider) firstTools() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.calls) == 0 {
		return nil
	}
	return p.calls[0]
}

func (p *profileNetRecorderProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.record(req)
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *profileNetRecorderProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.record(req)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
}

func profileNetHas(name string, names []string) bool {
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}

// profileNetDDGS 是无 key 的 web_search 后端；profileNetDeepSeek 是另一条联网出口
// （deepSeekTools 只在 Backend=="deepseek" 且 key 非空时返回两个工具）。
func profileNetDDGS() WebSearchOpts {
	return WebSearchOpts{Enabled: true, Backend: "ddgs"}
}

func profileNetDeepSeek() WebSearchOpts {
	return WebSearchOpts{Enabled: true, Backend: "deepseek", DeepSeekAPIKey: "not-a-real-credential"}
}

// profileNetRuntime 造一个把点名的联网工具全部禁掉的档位。Redteam 档本身 disabled_tools
// 为空，这里显式列名：测的是「字面量读档位」，不是某一份 yaml 的内容。
func profileNetRuntime(disabled ...string) *taskprofile.Runtime {
	return &taskprofile.Runtime{Key: "redteam", DisabledTools: disabled}
}

// profileNetCase 是每一个构造路径都要过的四种情形：
//   - 未挂档位 + 该后端 → 联网工具必须在（改前行为，对照组）
//   - 挂档位禁该后端全部联网工具 → 全不在，且基础工具幸存（证明过滤没连基础工具一起清）
//   - 挂档位只禁 deepseek_fetch → deepseek_search 仍在（两个名字分别判）
func profileNetAssert(t *testing.T, label, control string, cs profileNetCases) {
	t.Helper()
	if !profileNetHas(control, cs.plainDDGS) {
		t.Fatalf("%s: 对照组缺少基础工具 %q（工具表没建起来，本用例不成立）: %v", label, control, cs.plainDDGS)
	}
	if !profileNetHas("WebFetch", cs.plainDDGS) || !profileNetHas("web_search", cs.plainDDGS) {
		t.Fatalf("%s: 未挂档位时 WebFetch / web_search 必须都在（改前行为）: %v", label, cs.plainDDGS)
	}
	if !profileNetHas("WebFetch", cs.plainDS) || !profileNetHas("deepseek_search", cs.plainDS) || !profileNetHas("deepseek_fetch", cs.plainDS) {
		t.Fatalf("%s: 未挂档位（deepseek 后端）时 WebFetch / deepseek_search / deepseek_fetch 必须都在: %v", label, cs.plainDS)
	}

	if !profileNetHas(control, cs.gatedDDGS) {
		t.Fatalf("%s: 挂了档位也不能把基础工具 %q 一起清掉: %v", label, control, cs.gatedDDGS)
	}
	if profileNetHas("WebFetch", cs.gatedDDGS) || profileNetHas("web_search", cs.gatedDDGS) {
		t.Fatalf("%s: redteam 禁用 WebFetch/web_search 后，SDK 会话层仍注入了它们（Options 字面量没读档位）: %v", label, cs.gatedDDGS)
	}
	if !profileNetHas(control, cs.gatedDS) {
		t.Fatalf("%s: 挂了档位也不能把基础工具 %q 一起清掉: %v", label, control, cs.gatedDS)
	}
	if profileNetHas("WebFetch", cs.gatedDS) || profileNetHas("deepseek_search", cs.gatedDS) || profileNetHas("deepseek_fetch", cs.gatedDS) {
		t.Fatalf("%s: redteam 禁用三个名字后 deepseek 后端仍注入了联网工具（Options 字面量没读档位）: %v", label, cs.gatedDS)
	}

	if !profileNetHas("deepseek_search", cs.partialDS) {
		t.Fatalf("%s: 只禁 deepseek_fetch 时 deepseek_search 必须留下（两个名字分别判）: %v", label, cs.partialDS)
	}
	if profileNetHas("deepseek_fetch", cs.partialDS) {
		t.Fatalf("%s: 禁用 deepseek_fetch 后仍注入了它: %v", label, cs.partialDS)
	}
}

// profileNetCases 是一个构造路径在四种情形下收到的工具名。
type profileNetCases struct {
	plainDDGS, gatedDDGS, plainDS, gatedDS, partialDS []string
}

// TestWorkerExecuteSessionNetToolsRespectProfile：worker 的 agentcore.Options 字面量
// （agent/worker.go:589 Tools / :595 EnableWebFetch / :602 EnableWebSearch）按档取值，
// 走真实 Execute 路径。
func TestWorkerExecuteSessionNetToolsRespectProfile(t *testing.T) {
	defer profileNetStubAugment(t)()

	_, ts, expID, intent := profileNetStore(t)
	workDir := t.TempDir()
	run := func(ctx context.Context, ws WebSearchOpts) []string {
		prov := &profileNetRecorderProvider{}
		w := NewWorker(prov, "test-model", workDir, nil, 0, 3)
		w.SetWebSearch(ws)
		w.SetRunTimeout(30 * time.Second)
		if _, _, err := w.Execute(ctx, "profile-net", expID, nil, ts, intent, nil, nil, nil, nil); err != nil {
			t.Fatalf("worker.Execute: %v", err)
		}
		return prov.firstTools()
	}
	profileNetAssert(t, "worker", "Bash", profileNetCases{
		plainDDGS: run(context.Background(), profileNetDDGS()),
		gatedDDGS: run(profileNetWith(profileNetRuntime("WebFetch", "web_search")), profileNetDDGS()),
		plainDS:   run(context.Background(), profileNetDeepSeek()),
		gatedDS:   run(profileNetWith(profileNetRuntime("WebFetch", "web_search", "deepseek_search", "deepseek_fetch")), profileNetDeepSeek()),
		partialDS: run(profileNetWith(profileNetRuntime("deepseek_fetch")), profileNetDeepSeek()),
	})
}

// TestPlannerPlanSessionNetToolsRespectProfile：planner 的 opts 字面量
// （agent/planner.go:467 Tools / :472 EnableWebFetch / :479 EnableWebSearch）按档取值，
// 走真实 Plan 路径。
func TestPlannerPlanSessionNetToolsRespectProfile(t *testing.T) {
	defer profileNetStubAugment(t)()

	_, ts, expID, _ := profileNetStore(t)
	workDir := t.TempDir()
	run := func(ctx context.Context, ws WebSearchOpts) []string {
		prov := &profileNetRecorderProvider{}
		p := NewPlanner(prov, "test-model", workDir, nil, 0, 3)
		p.SetWebSearch(ws)
		if _, _, err := p.Plan(ctx, expID, nil, ts, "验证联网工具按档关闭", nil, nil); err != nil {
			t.Fatalf("planner.Plan: %v", err)
		}
		return prov.firstTools()
	}
	profileNetAssert(t, "planner", "Bash", profileNetCases{
		plainDDGS: run(context.Background(), profileNetDDGS()),
		gatedDDGS: run(profileNetWith(profileNetRuntime("WebFetch", "web_search")), profileNetDDGS()),
		plainDS:   run(context.Background(), profileNetDeepSeek()),
		gatedDS:   run(profileNetWith(profileNetRuntime("WebFetch", "web_search", "deepseek_search", "deepseek_fetch")), profileNetDeepSeek()),
		partialDS: run(profileNetWith(profileNetRuntime("deepseek_fetch")), profileNetDeepSeek()),
	})
}

// TestMainAgentChatSessionNetToolsRespectProfile：mainagent 的 opts 字面量
// （agent/mainagent.go:163 Tools / :168 EnableWebFetch / :175 EnableWebSearch）按档取值，
// 走真实 Chat 路径。
func TestMainAgentChatSessionNetToolsRespectProfile(t *testing.T) {
	defer profileNetStubAugment(t)()

	_, ts, expID, _ := profileNetStore(t)
	workDir := t.TempDir()
	run := func(ctx context.Context, ws WebSearchOpts) []string {
		prov := &profileNetRecorderProvider{}
		m := NewMainAgent(prov, "test-model", workDir, nil, 0, 3)
		m.SetWebSearch(ws)
		if _, err := m.Chat(ctx, expID, 0, nil, ts, "验证联网工具按档关闭", "开始", nil, nil, nil, nil, nil); err != nil {
			t.Fatalf("mainagent.Chat: %v", err)
		}
		return prov.firstTools()
	}
	profileNetAssert(t, "mainagent", "Read", profileNetCases{
		plainDDGS: run(context.Background(), profileNetDDGS()),
		gatedDDGS: run(profileNetWith(profileNetRuntime("WebFetch", "web_search")), profileNetDDGS()),
		plainDS:   run(context.Background(), profileNetDeepSeek()),
		gatedDS:   run(profileNetWith(profileNetRuntime("WebFetch", "web_search", "deepseek_search", "deepseek_fetch")), profileNetDeepSeek()),
		partialDS: run(profileNetWith(profileNetRuntime("deepseek_fetch")), profileNetDeepSeek()),
	})
}

// TestChatAgentChatSessionNetToolsRespectProfile：chat 的 opts 字面量
// （agent/chat.go:144 Tools / :148 EnableWebFetch / :155 EnableWebSearch）按档取值，
// 走真实 Chat 路径。webSearch 入参传 true，否则 ws.Enabled 被置假、ddgs 后端的对照组
// 里也不会有 web_search，用例就测不出问题。
func TestChatAgentChatSessionNetToolsRespectProfile(t *testing.T) {
	defer profileNetStubAugment(t)()

	dir := t.TempDir()
	run := func(ctx context.Context, ws WebSearchOpts) []string {
		prov := &profileNetRecorderProvider{}
		c := NewChatAgent(prov, "test-model", dir, nil, 100000)
		c.SetWebSearch(ws)
		if _, err := c.Chat(ctx, "mainagent", "conv-profile-net", "你好", 3, time.Minute, true, nil); err != nil {
			t.Fatalf("chat.Chat: %v", err)
		}
		return prov.firstTools()
	}
	profileNetAssert(t, "chat", "Read", profileNetCases{
		plainDDGS: run(context.Background(), profileNetDDGS()),
		gatedDDGS: run(profileNetWith(profileNetRuntime("WebFetch", "web_search")), profileNetDDGS()),
		plainDS:   run(context.Background(), profileNetDeepSeek()),
		gatedDS:   run(profileNetWith(profileNetRuntime("WebFetch", "web_search", "deepseek_search", "deepseek_fetch")), profileNetDeepSeek()),
		partialDS: run(profileNetWith(profileNetRuntime("deepseek_fetch")), profileNetDeepSeek()),
	})
}

// TestAugmentToolsFiltersInjectedDomainAndShellTools 钉住「ToolResolve 注入的领域工具与
// 5 个 shell_* 也在过滤范围内」。注入体用真实对象：领域工具取自本包
// NewToolSet(nil, "").AllDomainTools()，shell_* 取自 SDK 的 actool.ShellSessionTools()，
// 追加形状照 server/assembly.go 的注入体（base 在前、注入在后）。过滤若放在 ToolResolve
// 之前，本用例必红。
//
// 注意：server 包那段真实的 ToolResolve 闭包（wireTools，含 DB 绑定过滤、领域工具注入、
// interactive_shell 闸）本身跑不到这里——agent 测试不能 import server（server imports
// agent）。真实闭包的覆盖需要在 server 包补一条（见回报的「需另行处理」）。
func TestAugmentToolsFiltersInjectedDomainAndShellTools(t *testing.T) {
	oldResolve, oldAugment := ToolResolve, ToolAugment
	t.Cleanup(func() { ToolResolve, ToolAugment = oldResolve, oldAugment })
	ToolAugment = nil

	domain := NewToolSet(nil, "").AllDomainTools()
	if len(domain) == 0 {
		t.Fatal("AllDomainTools 为空，注入体无从构造")
	}
	// 挑两个真实领域工具当被禁项；再挑一个留在注入体里当对照。
	var bannedDomain, keptDomain string
	for _, tl := range domain {
		switch tl.Name() {
		case "insert_assets":
			bannedDomain = tl.Name()
		case "record_fact":
			keptDomain = tl.Name()
		}
	}
	if bannedDomain == "" || keptDomain == "" {
		t.Fatalf("领域工具清单变了，找不到 insert_assets / record_fact: %v", profileToolNames(domain))
	}
	injected := append(append([]actool.CoreTool{}, domain...), actool.ShellSessionTools()...)
	ToolResolve = func(_ context.Context, _ string, base []actool.CoreTool) []actool.CoreTool {
		return append(append([]actool.CoreTool{}, base...), injected...)
	}
	var shellNames []string
	for _, tl := range actool.ShellSessionTools() {
		shellNames = append(shellNames, tl.Name())
	}
	if len(shellNames) != 5 {
		t.Fatalf("SDK 的 shell_* 工具族应含 5 个，实际 %d: %v", len(shellNames), shellNames)
	}
	gatedNames := append(append([]string{}, shellNames...), bannedDomain)

	base := []actool.CoreTool{profileFakeTool("Bash")}

	// 对照：不挂档位时注入的领域工具与五个 shell_* 都在（注入链本身的回归）。
	plain, _, cleanup := AugmentTools(context.Background(), "worker", base)
	defer cleanup()
	plainNames := profileToolNames(plain)
	for _, n := range append(append([]string{}, gatedNames...), keptDomain) {
		if !profileNetHas(n, plainNames) {
			t.Fatalf("未挂档位时注入工具 %q 必须在，got %v", n, plainNames)
		}
	}

	ctx := taskprofile.WithRuntime(context.Background(), profileNetRuntime(gatedNames...))
	out, _, cleanup2 := AugmentTools(ctx, "worker", base)
	defer cleanup2()
	got := profileToolNames(out)
	for _, n := range gatedNames {
		if profileNetHas(n, got) {
			t.Fatalf("被禁的注入工具 %q 仍在最终工具表: %v", n, got)
		}
	}
	// 相对断言（计划 08.md:59 的口径）：过滤前后的输出「正好相差被禁的项」，其余逐项不变、
	// 顺序不变。不写「某个工具一定在全局名单里」这类绝对断言。
	banned := make(map[string]bool, len(gatedNames))
	for _, n := range gatedNames {
		banned[n] = true
	}
	want := make([]string, 0, len(plainNames))
	for _, n := range plainNames {
		if !banned[n] {
			want = append(want, n)
		}
	}
	if !profileSameStrings(got, want) {
		t.Fatalf("过滤结果应恰好等于「过滤前减去被禁项」且保序\n got: %v\nwant: %v", got, want)
	}
	if len(want) == len(plainNames) {
		t.Fatalf("被禁项一个都没被剔掉，过滤没生效: %v", plainNames)
	}
}

// profileNetWith 把档位 Runtime 挂上 ctx。
func profileNetWith(rt *taskprofile.Runtime) context.Context {
	return taskprofile.WithRuntime(context.Background(), rt)
}

// profileNetStubAugment 把 ToolAugment / ToolResolve 置空并返回还原函数（defer 调用），
// 让四条会话用例只看构造路径本身，不受 DB 装配链影响。
func profileNetStubAugment(t *testing.T) func() {
	t.Helper()
	oldAugment, oldResolve := ToolAugment, ToolResolve
	ToolAugment, ToolResolve = nil, nil
	return func() { ToolAugment, ToolResolve = oldAugment, oldResolve }
}

// profileNetStore 建一条临时探索（cleanup 级联删节点）并返回 store 与一个 running 意图。
func profileNetStore(t *testing.T) (*db.DB, *db.ExplorationStore, int64, *db.Node) {
	t.Helper()
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	dbtest.AssertCurrentDatabase(t, pg)
	t.Cleanup(func() { _ = pg.Close() })
	expID, err := pg.CreateExploration("档位联网工具测试", "验证四处会话构造按档关闭联网工具")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := pg.Exploration(expID)
	payload := map[string]any{"summary": "只读探测"}
	intentID, err := ts.AddNode("intent", payload, 0, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(payload)
	return pg, ts, expID, &db.Node{ID: intentID, Payload: raw}
}
