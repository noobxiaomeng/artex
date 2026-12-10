package server

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/poc"
	"github.com/Autumn-27/artex/taskprofile"
	"github.com/Autumn-27/norma/llm"
)

// 本文件的用例钉住「fofa_scout 的指纹 → 产品直接喂 search_poc」：路由给 fofa_scout 的测绘意图收尾时，
// 系统按它登记的资产上的产品逐个查本地 PoC 库，把结果写成一条挂在意图下的事实。做成确定性的代码、
// 不靠模型自觉——专属 slot 目前实际按普通 worker 的提示词与工具绑定执行（agent/worker.go 写死 "worker"），
// 给 fofa_scout 绑 search_poc、在它的提示词里写纪律，要等那个缺陷修了才生效，这里一并钉住。

// scoutPocSpecs 是每个用例都会写进本地 PoC 库的几条：两条 tomcat 的验证类、一条 tomcat 的利用类
// （SRC 档看不到；通用档 2026-12-10 起看得到）、一条停用的、一条 spring_boot 的验证类。
var scoutPocSpecs = []struct {
	key, name, product, category string
	enabled                      bool
}{
	{"r36-scout-tomcat-ajp", "Tomcat AJP 文件读取", "tomcat", poc.CategoryVerify, true},
	{"r36-scout-tomcat-rce", "Tomcat 管理后台 RCE", "tomcat", poc.CategoryExploit, true},
	{"r36-scout-tomcat-off", "Tomcat 样例目录泄露", "tomcat", poc.CategoryVerify, false},
	{"r36-scout-spring-boot", "Spring Boot Actuator 未授权访问", "spring_boot", poc.CategoryVerify, true},
}

type scoutFixture struct {
	t      *testing.T
	m      *Manager
	e      *Engine
	task   *Task
	intent *db.Node
	pocs   map[string]int64 // PoC key → 库里的编号
	assets []int64
	acts   []db.Activity
}

// newScoutFixture 建任务、探索图、一条路由给 agentKey 的意图（open 态），并写好 scoutPocSpecs。
func newScoutFixture(t *testing.T, profile, agentKey string) *scoutFixture {
	t.Helper()
	m := profileContextTestManager(t)
	f := &scoutFixture{t: t, m: m, e: NewEngine(m), pocs: map[string]int64{}}
	f.task = newProfileContextTask(t, m, f.e, profile, "standard")
	id, err := f.task.Store.AddIntent(map[string]any{"summary": "FOFA 测绘", "agent": agentKey}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if f.intent, err = f.task.Store.GetNode(id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, key := range scoutPocSpecs {
			if _, err := m.pg.Exec(`DELETE FROM pocs WHERE key=$1`, key.key); err != nil {
				t.Errorf("清理测试用的 PoC %s: %v", key.key, err)
			}
		}
		if len(f.assets) > 0 {
			if _, err := m.pg.Exec(`DELETE FROM assets WHERE id = ANY($1)`, f.assets); err != nil {
				t.Errorf("清理测试用的资产: %v", err)
			}
		}
	})
	for _, spec := range scoutPocSpecs {
		enabled := spec.enabled
		pocID, _, err := m.pg.UpsertPoc(t.Context(), poc.Input{
			Key: spec.key, Name: spec.name, Product: spec.product, Category: spec.category,
			Source: poc.SourceManual, Enabled: &enabled,
		})
		if err != nil {
			t.Fatalf("写入测试用的 PoC %s: %v", spec.key, err)
		}
		f.pocs[spec.key] = pocID
	}
	return f
}

// assetURL 给每个测试资产一个不重复的地址（资产按地址合并，复用会带上别的用例的指纹）。
func (f *scoutFixture) assetURL() string {
	return fmt.Sprintf("https://scout-%d-%d.example.com/", mustParseTaskID(f.t, f.task.ID), len(f.assets))
}

// addAsset 写一个带指纹的资产并锚定到意图上（insert_assets 落账后的样子）。
func (f *scoutFixture) addAsset(techs ...string) {
	f.t.Helper()
	url := f.assetURL()
	id, err := f.m.assets.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: url, Technologies: techs, TaskID: mustParseTaskID(f.t, f.task.ID),
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.assets = append(f.assets, id)
	if err := f.task.Store.Anchor(f.intent.ID, id); err != nil {
		f.t.Fatal(err)
	}
}

func (f *scoutFixture) ctx() context.Context {
	f.t.Helper()
	rt, err := profileRuntimeForTask(f.m.pg, f.task)
	if err != nil || rt == nil {
		f.t.Fatalf("读任务档位: rt=%v err=%v", rt, err)
	}
	return taskprofile.WithRuntime(f.t.Context(), rt)
}

func (f *scoutFixture) emit(a db.Activity) { f.acts = append(f.acts, a) }

// linkedFacts 取这条意图产出的事实。
func (f *scoutFixture) linkedFacts() []*db.Node {
	f.t.Helper()
	ids, err := f.task.Store.FactsYielded(f.intent.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	nodes, err := f.task.Store.NodesByIDs(ids)
	if err != nil {
		f.t.Fatal(err)
	}
	return nodes
}

// factText 解出事实的 payload，并把几个字段的文本拼成一段方便做包含判断。
func factText(t *testing.T, n *db.Node) (map[string]any, string) {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		t.Fatalf("事实 payload 不是合法 JSON：%v\n%s", err, n.Payload)
	}
	parts := []string{}
	for _, key := range []string{"summary", "detail", "evidence"} {
		if s, ok := payload[key].(string); ok {
			parts = append(parts, s)
		}
	}
	return payload, strings.Join(parts, "\n")
}

func (f *scoutFixture) pocRef(key string) string { return fmt.Sprintf("#%d", f.pocs[key]) }

func TestScoutRouted(t *testing.T) {
	intent := func(payload string) *db.Node {
		return &db.Node{Kind: db.KindIntent, Payload: json.RawMessage(payload)}
	}
	cases := []struct {
		name   string
		node   *db.Node
		routed bool
	}{
		{name: "add_intent 带了 agent 参数", node: intent(`{"summary":"测绘","agent":"fofa_scout"}`), routed: true},
		{name: "路由给别的 agent", node: intent(`{"summary":"测绘","agent":"worker"}`)},
		{name: "没带 agent 参数", node: intent(`{"summary":"测绘"}`)},
		{name: "payload 不是对象", node: intent(`[]`)},
		{name: "payload 为空", node: intent(``)},
		{name: "不是意图", node: &db.Node{Kind: db.KindFact, Payload: json.RawMessage(`{"agent":"fofa_scout"}`)}},
		{name: "nil"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := scoutRouted(c.node); got != c.routed {
				t.Fatalf("scoutRouted = %v，期望 %v", got, c.routed)
			}
		})
	}
}

func TestLinkScoutPocs(t *testing.T) {
	// 建好夹具、登记资产、走一次钩子，返回那唯一一条事实。
	run := func(t *testing.T, profile string, techs ...[]string) (*scoutFixture, *db.Node) {
		t.Helper()
		f := newScoutFixture(t, profile, FofaScoutAgentKey)
		for _, list := range techs {
			f.addAsset(list...)
		}
		f.e.linkScoutPocs(f.ctx(), f.task, f.intent, f.emit)
		facts := f.linkedFacts()
		if len(facts) != 1 {
			t.Fatalf("应写出 1 条事实，实际 %d 条", len(facts))
		}
		return f, facts[0]
	}

	t.Run("命中的 PoC 按产品列进事实，挂在意图下；库里没有的产品也点明", func(t *testing.T) {
		// SRC 档看不到利用类；通用档 2026-12-10 起看得到，见下一个用例。
		f, fact := run(t, "src", []string{"Apache-Tomcat"}, []string{"nginx/1.25.3"}, []string{"Spring Boot"}, nil)
		if fact.Kind != db.KindFact || fact.Origin != FofaScoutAgentKey || fact.State != "confirmed" {
			t.Fatalf("事实的形态不对：kind=%s origin=%s state=%s", fact.Kind, fact.Origin, fact.State)
		}
		payload, text := factText(t, fact)
		for _, want := range []string{"tomcat", f.pocRef("r36-scout-tomcat-ajp"), "spring boot", f.pocRef("r36-scout-spring-boot"), "Tomcat AJP 文件读取", "search_poc(id="} {
			if !strings.Contains(text, want) {
				t.Errorf("事实里应有 %q：\n%s", want, text)
			}
		}
		for _, lack := range []string{f.pocRef("r36-scout-tomcat-rce"), f.pocRef("r36-scout-tomcat-off")} {
			if strings.Contains(text, lack) {
				t.Errorf("SRC 档看不到利用类、停用的也不列，事实里不该有 %s：\n%s", lack, text)
			}
		}
		summary, _ := payload["summary"].(string)
		if !strings.Contains(summary, "nginx") || !strings.Contains(summary, "没有") {
			t.Errorf("摘要里应点明库里没有 nginx 的 PoC：%q", summary)
		}
		link, ok := payload["poc_link"].(map[string]any)
		if !ok || link["intent_id"] != float64(f.intent.ID) {
			t.Errorf("事实应带 poc_link 标记（记来源意图 %d）：%v", f.intent.ID, payload["poc_link"])
		}
		if len(f.acts) != 1 || f.acts[0].Kind != "text" || f.acts[0].Summary != summary {
			t.Errorf("应发一条文字活动、摘要同事实：%+v", f.acts)
		}
	})

	t.Run("通用档与红队档看得到利用类", func(t *testing.T) {
		for _, key := range []string{"general", "redteam"} {
			f, fact := run(t, key, []string{"Tomcat"})
			_, text := factText(t, fact)
			if !strings.Contains(text, f.pocRef("r36-scout-tomcat-rce")) {
				t.Errorf("%s 档应列出利用类的 PoC %s：\n%s", key, f.pocRef("r36-scout-tomcat-rce"), text)
			}
			if strings.Contains(text, f.pocRef("r36-scout-tomcat-off")) {
				t.Errorf("%s 档：停用的 PoC 不该列：\n%s", key, text)
			}
		}
	})

	t.Run("重复收尾不重复写", func(t *testing.T) {
		f, _ := run(t, "general", []string{"Tomcat"})
		f.e.linkScoutPocs(f.ctx(), f.task, f.intent, f.emit)
		if facts := f.linkedFacts(); len(facts) != 1 {
			t.Fatalf("第二次收尾后应还是 1 条事实，实际 %d 条", len(facts))
		}
		if len(f.acts) != 1 {
			t.Fatalf("第二次收尾不应再发活动，实际发了 %d 条", len(f.acts))
		}
	})

	t.Run("不是路由给 fofa_scout 的意图不写", func(t *testing.T) {
		f := newScoutFixture(t, "general", "worker")
		f.addAsset("Tomcat")
		f.e.linkScoutPocs(f.ctx(), f.task, f.intent, f.emit)
		if facts := f.linkedFacts(); len(facts) != 0 || len(f.acts) != 0 {
			t.Fatalf("普通 worker 的意图不该写事实、不该发活动：facts=%d acts=%d", len(facts), len(f.acts))
		}
	})

	t.Run("资产上没有指纹（或只剩泛词）不写", func(t *testing.T) {
		f := newScoutFixture(t, "general", FofaScoutAgentKey)
		f.addAsset()
		f.addAsset("SPA")
		f.e.linkScoutPocs(f.ctx(), f.task, f.intent, f.emit)
		if facts := f.linkedFacts(); len(facts) != 0 || len(f.acts) != 0 {
			t.Fatalf("没有产品词就不该写事实、不该发活动：facts=%d acts=%d", len(facts), len(f.acts))
		}
	})

	t.Run("全都查不到也写一条否定事实，省得后面反复查本地库", func(t *testing.T) {
		f, fact := run(t, "general", []string{"OpenResty"}, []string{"Tengine"})
		payload, text := factText(t, fact)
		summary, _ := payload["summary"].(string)
		for _, want := range []string{"没有", "openresty", "tengine"} {
			if !strings.Contains(summary, want) {
				t.Errorf("否定事实的摘要里应有 %q：%q", want, summary)
			}
		}
		if !strings.Contains(text, "联网检索") {
			t.Errorf("否定事实应指路改走联网检索：\n%s", text)
		}
		if strings.Contains(text, f.pocRef("r36-scout-tomcat-ajp")) {
			t.Errorf("否定事实里不该出现任何 PoC 编号：\n%s", text)
		}
	})
}

// scoutScriptedProvider 是脚本化的模型：第一次请求让 worker 登记一个带指纹的资产，之后收尾。
type scoutScriptedProvider struct {
	url   string
	techs []string
	calls int
}

func (p *scoutScriptedProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls++
		var events []llm.StreamEvent
		if p.calls == 1 {
			input, _ := json.Marshal(map[string]any{
				"assets": []map[string]any{{"type": "service", "url": p.url, "technologies": p.techs}},
			})
			events = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "scout-insert-1", ToolName: "insert_assets"},
				{Type: llm.SEToolInputJSON, Text: string(input)},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		} else {
			events = []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "资产已入库"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
				{Type: llm.SEMessageStop},
			}
		}
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *scoutScriptedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// TestRunIntentLinksScoutPocs 走真实的 runIntent：worker 经 insert_assets 登记了带指纹的资产、正常收尾之后，
// 事实已经挂在意图下——钩子接在收尾路径上，而不是只在某个入口被人调用。
func TestRunIntentLinksScoutPocs(t *testing.T) {
	f := newScoutFixture(t, "general", FofaScoutAgentKey)
	url := f.assetURL()
	provider := &scoutScriptedProvider{url: url, techs: []string{"Apache-Tomcat"}}
	worker := agent.NewWorker(provider, "scout-test", t.TempDir(), nil, 0, 5)
	// runIntent 只处理已认领（running）的意图。
	if err := f.task.Store.SetIntentState(f.intent.ID, "running"); err != nil {
		t.Fatal(err)
	}
	// 资产由 worker 写入，收尾后按「锚定在这条意图上的」清理。
	intentID := f.intent.ID
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM assets a USING exploration_anchors ea WHERE ea.asset_id=a.id AND ea.node_id=$1`, intentID)
	})

	if !f.e.runIntent(f.e.execContextFor(t.Context(), f.task.ID), f.task, FofaScoutSlotName, worker, f.intent, "", "") {
		t.Fatal("runIntent 返回 false")
	}
	if provider.calls != 2 {
		t.Fatalf("模型应被请求 2 次（登记资产、收尾），实际 %d 次", provider.calls)
	}
	node, err := f.task.Store.GetNode(f.intent.ID)
	if err != nil || node.State != "done" {
		t.Fatalf("意图应正常结束：node=%+v err=%v", node, err)
	}
	// 收尾会写两条事实（本地 PoC 的预查、离线漏洞库的预查，后者在 fofa_scout_vulnintel_test.go 里钉）；这里只看前一条。
	facts := scoutMarkedFacts(t, f, "poc_link")
	if len(facts) != 1 {
		t.Fatalf("收尾后应挂着 1 条本地 PoC 的事实，实际 %d 条", len(facts))
	}
	payload, text := factText(t, facts[0])
	if !strings.Contains(text, f.pocRef("r36-scout-tomcat-ajp")) {
		t.Fatalf("事实里应有 tomcat 的 PoC %s：\n%s", f.pocRef("r36-scout-tomcat-ajp"), text)
	}
	// 这条事实也进了意图的活动流水（界面上看得到系统查了什么）。
	acts, _, err := f.task.Store.ActivityList(&f.intent.ID, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	summary, _ := payload["summary"].(string)
	found := false
	for _, a := range acts {
		if a.Kind == "text" && a.Summary == summary {
			found = true
		}
	}
	if !found {
		t.Fatalf("意图的活动流水里应有这条事实的摘要 %q：%+v", summary, acts)
	}
}

// TestFofaScoutPromptAsksForPocLookup 钉住提示词纪律：识别出产品后查本地 PoC 库，命中就把编号记进 fact。
func TestFofaScoutPromptAsksForPocLookup(t *testing.T) {
	for _, want := range []string{"search_poc(product=", "PoC 编号"} {
		if !strings.Contains(agent.FofaScoutDefaultPrompt, want) {
			t.Fatalf("fofa_scout 的内置提示词里应有 %q", want)
		}
	}
}
