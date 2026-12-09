package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// 「只做中高危」三件套的用例：开关判定、add_intent 的优先级闸、report_finding 的入库门槛、
// 收束工具、影响优先文案（闸的说明走系统提示，不走工具描述）。闸开着用 SetSrcLowGate 注入
// （线上的判定由 server 给，这里只管工具层的口径）。

// gatedToolSet 造一个挂着探索图的 ToolSet，并按 on 注入「只做中高危」的判定；gate 每被读一次记一次。
func gatedToolSet(t *testing.T, on bool) (*ToolSet, *int) {
	t.Helper()
	tools, reads, _ := gatedToolSetOnDB(t, on)
	return tools, reads
}

// gatedToolSetOnDB 同 gatedToolSet，并把库的句柄一并返回（有的用例要把库弄坏）。
func gatedToolSetOnDB(t *testing.T, on bool) (*ToolSet, *int, *db.DB) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("impact gate", "找出可利用的高危问题", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	tools := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	reads := 0
	tools.SetSrcLowGate(func() bool {
		reads++
		return on
	})
	return tools, &reads, d
}

func TestHighImpactOnly(t *testing.T) {
	t.Run("server 没注入判定（主 agent 的直投工具集）：不算只做中高危", func(t *testing.T) {
		if (&ToolSet{}).highImpactOnly() {
			t.Fatal("没注入判定时应为 false")
		}
	})
	t.Run("注入的判定说不是：false", func(t *testing.T) {
		tools, _ := gatedToolSet(t, false)
		if tools.highImpactOnly() {
			t.Fatal("判定为 false 时应为 false")
		}
	})
	t.Run("注入的判定说是：true", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		if !tools.highImpactOnly() {
			t.Fatal("判定为 true 时应为 true")
		}
	})
	t.Run("一轮里只读一次（每个 ToolSet 缓存判定，不让同一次规划的多次调用各查一遍库）", func(t *testing.T) {
		tools, reads := gatedToolSet(t, true)
		for range 3 {
			tools.highImpactOnly()
		}
		if *reads != 1 {
			t.Fatalf("判定被读了 %d 次，期望 1 次", *reads)
		}
	})
}

func addIntentJSON(t *testing.T, tools *ToolSet, args string) (actool.Result, string) {
	t.Helper()
	res, err := tools.addIntent().Call(t.Context(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("工具把错误当 error 返回了（应当装进结果里给模型看）：%v", err)
	}
	if len(res.Content) != 1 {
		t.Fatalf("返回了 %d 段内容，期望 1 段", len(res.Content))
	}
	return res, res.Content[0].Text
}

func TestAddIntentImpactGate(t *testing.T) {
	t.Run("闸开：没给 priority 被拒（省略就默认成中危，闸等于没有）", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		res, text := addIntentJSON(t, tools, `{"summary":"看看有没有安全响应头"}`)
		if !res.IsError || !strings.Contains(text, "priority 必填") || !strings.Contains(text, "medium=5") {
			t.Fatalf("期望被拒并说明 priority 必填，实际 isError=%v %q", res.IsError, text)
		}
	})
	t.Run("闸开：低于中危被拒，并说明出路", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		res, text := addIntentJSON(t, tools, `{"summary":"检查 Cookie 的 Secure 标志","priority":3}`)
		for _, want := range []string{"priority=3 低于 5", "只做中高危", "整条链的最终影响", "SRC 收录规则"} {
			if !res.IsError || !strings.Contains(text, want) {
				t.Errorf("拒绝的理由里应说明 %q：isError=%v %q", want, res.IsError, text)
			}
		}
	})
	t.Run("闸开：中危照常创建", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		res, text := addIntentJSON(t, tools, `{"summary":"验证 SQL 注入能否读出用户表","priority":5}`)
		if res.IsError || !strings.HasPrefix(text, "intent created: ") {
			t.Fatalf("中危方向应能创建，实际 isError=%v %q", res.IsError, text)
		}
	})
	t.Run("闸开：批量里逐条判，合格的照常创建、不合格的进 errors", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		res, text := addIntentJSON(t, tools,
			`{"intents":[{"summary":"a","priority":4},{"summary":"b","priority":9},{"summary":"c"}]}`)
		if res.IsError {
			t.Fatalf("批量提交不应整体报错：%q", text)
		}
		var out struct {
			IDs    []int             `json:"ids"`
			Errors map[string]string `json:"errors"`
		}
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatalf("返回不是 JSON：%v %q", err, text)
		}
		if len(out.IDs) != 3 || out.IDs[0] != 0 || out.IDs[1] <= 0 || out.IDs[2] != 0 {
			t.Errorf("ids = %v，期望 [0, 正编号, 0]", out.IDs)
		}
		if len(out.Errors) != 2 || !strings.Contains(out.Errors["0"], "低于 5") || !strings.Contains(out.Errors["2"], "priority 必填") {
			t.Errorf("errors = %v，期望第 0 条低于 5、第 2 条 priority 必填", out.Errors)
		}
	})
	t.Run("闸关：维持原样——priority 省略或很低都照常创建", func(t *testing.T) {
		tools, _ := gatedToolSet(t, false)
		for _, args := range []string{`{"summary":"d"}`, `{"summary":"e","priority":2}`} {
			if res, text := addIntentJSON(t, tools, args); res.IsError || !strings.HasPrefix(text, "intent created: ") {
				t.Errorf("闸关时 %s 应能创建，实际 isError=%v %q", args, res.IsError, text)
			}
		}
	})
	t.Run("被拒的方向不留下意图节点", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		addIntentJSON(t, tools, `{"summary":"f","priority":1}`)
		nodes, err := tools.ts.ListByKind(db.KindIntent, 50)
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 0 {
			t.Fatalf("被拒后探索图里多了 %d 条意图", len(nodes))
		}
	})
}

// reportFindingJSON 调一次 report_finding，events 收下闸门的留痕。
func reportFindingJSON(t *testing.T, tools *ToolSet, args string, events *[]db.FindingGateEvent) (actool.Result, string) {
	t.Helper()
	tools.SetGateEventWriter(func(ev db.FindingGateEvent) { *events = append(*events, ev) })
	res, err := tools.addFinding().Call(t.Context(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("工具把错误当 error 返回了（应当装进结果里给模型看）：%v", err)
	}
	if len(res.Content) != 1 {
		t.Fatalf("返回了 %d 段内容，期望 1 段", len(res.Content))
	}
	return res, res.Content[0].Text
}

func TestReportFindingImpactGate(t *testing.T) {
	const lowFinding = `{"vulnclass":"安全响应头缺失","severity":"low","summary":"x",` +
		`"evidence":"curl -sI https://example.test | head -1\nHTTP/1.1 200 OK"}`
	t.Run("闸开：low 不入库，文案说清门槛与出路", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		var events []db.FindingGateEvent
		res, text := reportFindingJSON(t, tools, lowFinding, &events)
		for _, want := range []string{
			"severity=low 本次不予入库", "收录门槛", "不是让你把级别改高",
			"record_fact", "严禁为了通过门槛而虚报级别", "SRC 收录规则",
			"SRC 档：收录规则未声明收录低危",
		} {
			if !res.IsError || !strings.Contains(text, want) {
				t.Errorf("打回的话里应有 %q：isError=%v %q", want, res.IsError, text)
			}
		}
		// 档位不叫「模式」（老大 2026-12-02 定的口径）：模型侧的话术与界面一致。
		if strings.Contains(text, "SRC 模式") {
			t.Errorf("打回的话里不该再把档位叫成「SRC 模式」：%q", text)
		}
		if len(events) != 1 || events[0].Gate != "src_low_gate" || events[0].Action != "rejected" ||
			events[0].Severity != "low" {
			t.Errorf("应留一条 src_low_gate 的 rejected 事件，实际 %+v", events)
		}
	})
	t.Run("闸开：medium 不被这道闸拦", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		var events []db.FindingGateEvent
		_, text := reportFindingJSON(t, tools, `{"vulnclass":"sql","severity":"medium","summary":"m","evidence":"x"}`, &events)
		if strings.Contains(text, "不予入库") {
			t.Errorf("medium 不该被入库门槛拦：%q", text)
		}
	})
	// 门槛判的是锚定后的级别：验证码类被报成 medium、锚定表会压回 low 的，同样不入库。
	t.Run("闸开：锚定后压回 low 的 medium 也拦（登录无验证码）", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		var events []db.FindingGateEvent
		res, text := reportFindingJSON(t, tools,
			`{"vulnclass":"登录接口无验证码","severity":"medium","summary":"可无限次尝试密码",`+
				`"evidence":"curl -s -X POST https://t.example.test/login -d user=a\nHTTP/1.1 200 OK"}`, &events)
		if !res.IsError || !strings.Contains(text, "不予入库") {
			t.Fatalf("锚定后是 low 的 medium 应被入库门槛拦：isError=%v %q", res.IsError, text)
		}
		if len(events) != 1 || events[0].Gate != "src_low_gate" || events[0].Action != "rejected" ||
			events[0].Severity != "low" || events[0].Meta["from"] != "medium" {
			t.Fatalf("应留一条 src_low_gate 的 rejected 事件（带原始级别 medium），实际 %+v", events)
		}
		// 被拦下就不该再有 severity_cap：压级只对入库的记录留痕。
		for _, ev := range events {
			if ev.Gate == "severity_cap" {
				t.Fatalf("被拦下的记录不该留 severity_cap：%+v", events)
			}
		}
		// 不入库：探索图里没有漏洞节点。
		if nodes, err := tools.ts.ListByKind(db.KindFinding, 50); err != nil || len(nodes) != 0 {
			t.Fatalf("被拦下后不该留下漏洞节点：%v err=%v", nodes, err)
		}
	})
	// 闸关时同一条照常入库，压级与留痕都发生。
	t.Run("闸关：锚定压级照常留 severity_cap 与 severity_note", func(t *testing.T) {
		tools, _, pg := gatedToolSetOnDB(t, false)
		var events []db.FindingGateEvent
		res, text := reportFindingJSON(t, tools,
			`{"vulnclass":"登录接口无验证码","severity":"medium","summary":"可无限次尝试密码",`+
				`"evidence":"curl -s -X POST https://t.example.test/login -d user=a\nHTTP/1.1 200 OK"}`, &events)
		if res.IsError {
			t.Fatalf("闸关时不该被拦：%q", text)
		}
		var out struct {
			FindingID    int64  `json:"finding_id,string"`
			SeverityNote string `json:"severity_note"`
		}
		if err := json.Unmarshal([]byte(strings.SplitN(text, "\n", 2)[1]), &out); err != nil {
			t.Fatalf("返回不是 JSON：%v %q", err, text)
		}
		if out.FindingID <= 0 || !strings.Contains(out.SeverityNote, "从 medium 调整为 low") {
			t.Errorf("压级说明应有：id=%d note=%q", out.FindingID, out.SeverityNote)
		}
		stored, err := pg.GetFinding(out.FindingID)
		if err != nil || stored == nil {
			t.Fatalf("读回登记的漏洞失败：%v", err)
		}
		if stored.Severity != "low" {
			t.Errorf("落库的级别应是锚定后的 low，实际 %q", stored.Severity)
		}
		var capped bool
		for _, ev := range events {
			if ev.Gate == "severity_cap" && ev.Action == "capped" && ev.Severity == "low" && ev.Meta["from"] == "medium" {
				capped = true
			}
		}
		if !capped {
			t.Errorf("应留一条 severity_cap 的 capped 事件：%+v", events)
		}
	})
	t.Run("闸关：low 不经这道闸", func(t *testing.T) {
		tools, _ := gatedToolSet(t, false)
		var events []db.FindingGateEvent
		_, text := reportFindingJSON(t, tools, lowFinding, &events)
		if strings.Contains(text, "不予入库") {
			t.Errorf("闸关时 low 不该被入库门槛拦：%q", text)
		}
	})
}

// ---- 收束工具 ----

func concludeTool(t *testing.T, tools *ToolSet) actool.CoreTool {
	t.Helper()
	for _, tool := range tools.PlannerTools() {
		if tool.Name() == "conclude_no_high_impact" {
			return tool
		}
	}
	t.Fatal("规划器的工具表里没有 conclude_no_high_impact")
	return nil
}

func callTool(t *testing.T, tool actool.CoreTool, args string) (actool.Result, string) {
	t.Helper()
	res, err := tool.Call(t.Context(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("工具把错误当 error 返回了（应当装进结果里给模型看）：%v", err)
	}
	if len(res.Content) != 1 {
		t.Fatalf("返回了 %d 段内容，期望 1 段", len(res.Content))
	}
	return res, res.Content[0].Text
}

// statesOf 返回某一类节点的「id → 状态」。
func statesOf(t *testing.T, tools *ToolSet, kind string) map[int64]string {
	t.Helper()
	nodes, err := tools.ts.ListByKind(kind, 100)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		out[n.ID] = n.State
	}
	return out
}

// concludeFixture 造「只做中高危」的规划器工具集：任务有一个 open 目标、一条已经跑完的意图
// （收束要求任务至少跑过或停掉一条意图）、两条未开始的中危意图。返回工具集与那两条未开始意图的 id。
func concludeFixture(t *testing.T) (*ToolSet, []int64) {
	t.Helper()
	tools, ids, _ := concludeFixtureOnDB(t)
	return tools, ids
}

// concludeFixtureOnDB 同 concludeFixture，并把库的句柄一并返回。
func concludeFixtureOnDB(t *testing.T) (*ToolSet, []int64, *db.DB) {
	t.Helper()
	tools, _, pg := gatedToolSetOnDB(t, true)
	if _, err := tools.ts.AddNode(db.KindGoal, map[string]any{"summary": "找出可利用的高危问题"}, 0, "open", "user", nil); err != nil {
		t.Fatal(err)
	}
	done, err := tools.addOneIntent(intentItem{Summary: "已完成的指纹识别", Priority: 5})
	if err != nil {
		t.Fatal(err)
	}
	if err := tools.ts.SetIntentState(done, "done"); err != nil {
		t.Fatal(err)
	}
	ids := make([]int64, 0, 2)
	for _, summary := range []string{"验证登录接口的注入", "核实后台弱口令"} {
		id, err := tools.addOneIntent(intentItem{Summary: summary, Priority: 5})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return tools, ids, pg
}

func assertIntentsOpen(t *testing.T, tools *ToolSet, ids []int64) {
	t.Helper()
	states := statesOf(t, tools, db.KindIntent)
	for _, id := range ids {
		if states[id] != "open" {
			t.Errorf("意图 #%d 的状态 = %q，期望仍是 open", id, states[id])
		}
	}
}

func assertGoals(t *testing.T, tools *ToolSet, want string) {
	t.Helper()
	for id, state := range statesOf(t, tools, db.KindGoal) {
		if state != want {
			t.Errorf("目标 #%d 的状态 = %q，期望 %q", id, state, want)
		}
	}
}

func TestConcludeNoHighImpactIsOnlyOfferedWhenGated(t *testing.T) {
	t.Run("闸开：进规划器的工具表，是写工具", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		if concludeTool(t, tools).IsReadOnly(nil) {
			t.Error("收束工具会改任务状态，不能标成只读")
		}
	})
	t.Run("闸关：不进规划器的工具表", func(t *testing.T) {
		tools, _ := gatedToolSet(t, false)
		for _, tool := range tools.PlannerTools() {
			if tool.Name() == "conclude_no_high_impact" {
				t.Fatal("不做「只做中高危」的任务不该拿到收束工具")
			}
		}
	})
}

func TestConcludeNoHighImpact(t *testing.T) {
	t.Run("reason 必填；什么都没改", func(t *testing.T) {
		tools, ids := concludeFixture(t)
		res, text := callTool(t, concludeTool(t, tools), `{"reason":"   "}`)
		if !res.IsError || !strings.Contains(text, "reason 必填") {
			t.Fatalf("期望被拒并说明 reason 必填，实际 isError=%v %q", res.IsError, text)
		}
		assertIntentsOpen(t, tools, ids)
		assertGoals(t, tools, "open")
		if tools.concluded != "" {
			t.Errorf("被拒时不该标记已收束：%q", tools.concluded)
		}
	})
	t.Run("还有意图在跑：拒绝，什么都没改", func(t *testing.T) {
		tools, ids := concludeFixture(t)
		if ok, err := tools.ts.CompareAndSetIntentState(ids[1], "open", "running"); err != nil || !ok {
			t.Fatalf("造 running 意图失败：ok=%v err=%v", ok, err)
		}
		res, text := callTool(t, concludeTool(t, tools), `{"reason":"已排除注入与越权两条路径"}`)
		if !res.IsError || !strings.Contains(text, "running") {
			t.Fatalf("有意图在跑时应拒绝，实际 isError=%v %q", res.IsError, text)
		}
		if states := statesOf(t, tools, db.KindIntent); states[ids[0]] != "open" {
			t.Errorf("被拒时未开始的意图不该被停：%v", states)
		}
		assertGoals(t, tools, "open")
	})
	t.Run("没有 open 目标：拒绝，且未开始的意图不被停掉（先校验、后改动）", func(t *testing.T) {
		tools, ids := concludeFixture(t)
		for id := range statesOf(t, tools, db.KindGoal) {
			if err := tools.ts.SetNodeState(id, "met"); err != nil {
				t.Fatal(err)
			}
		}
		res, text := callTool(t, concludeTool(t, tools), `{"reason":"目标都已 met"}`)
		if !res.IsError || !strings.Contains(text, "没有 open 目标") {
			t.Fatalf("期望被拒并说明没有 open 目标，实际 isError=%v %q", res.IsError, text)
		}
		assertIntentsOpen(t, tools, ids)
	})
	t.Run("还没跑过任何意图：拒绝并让模型先派发，什么都不动", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		goal, err := tools.ts.AddNode(db.KindGoal, map[string]any{"summary": "找出可利用的高危问题"}, 0, "open", "user", nil)
		if err != nil {
			t.Fatal(err)
		}
		intent, err := tools.addOneIntent(intentItem{Summary: "验证登录接口的注入", Priority: 5})
		if err != nil {
			t.Fatal(err)
		}
		res, text := callTool(t, concludeTool(t, tools), `{"reason":"刚看了一下没什么可查的"}`)
		if !res.IsError || !strings.Contains(text, "还没开始探索") {
			t.Fatalf("期望被拒并说明还没开始探索，实际 isError=%v %q", res.IsError, text)
		}
		if got := statesOf(t, tools, db.KindIntent)[intent]; got != "open" {
			t.Errorf("被拒时意图被动了：state=%q", got)
		}
		if got := statesOf(t, tools, db.KindGoal)[goal]; got != "open" {
			t.Errorf("被拒时目标被动了：state=%q", got)
		}
		if tools.concluded != "" {
			t.Errorf("被拒时不该标记已收束：%q", tools.concluded)
		}
	})
	t.Run("成功：停掉未开始的意图、放弃 open 目标、写一条结论事实挂在起点下、标记已收束", func(t *testing.T) {
		tools, ids := concludeFixture(t)
		const reason = "登录接口参数化查询无注入点；后台无弱口令；未发现可达的未授权接口"
		res, text := callTool(t, concludeTool(t, tools), `{"reason":"`+reason+`"}`)
		if res.IsError {
			t.Fatalf("收束应成功：%q", text)
		}
		for _, want := range []string{"停止 2 条未开始意图，放弃 1 个目标", "结论事实 #", reason} {
			if !strings.Contains(text, want) {
				t.Errorf("返回里应有 %q：%q", want, text)
			}
		}
		if !strings.HasPrefix(tools.concluded, "已收束：范围内无中高危可行方向") {
			t.Errorf("concluded = %q", tools.concluded)
		}
		states := statesOf(t, tools, db.KindIntent)
		for _, id := range ids {
			if states[id] != "stopped" {
				t.Errorf("意图 #%d 的状态 = %q，期望 stopped", id, states[id])
			}
		}
		assertGoals(t, tools, "abandoned")
		// 结论事实：summary 带固定前缀、detail 是完整理由、挂在起点事实之下。
		facts, err := tools.ts.ListByKind(db.KindFact, 100)
		if err != nil {
			t.Fatal(err)
		}
		var conclusion *db.Node
		for _, f := range facts {
			if f.State == "confirmed" {
				conclusion = f
			}
		}
		if conclusion == nil {
			t.Fatalf("没有写入结论事实：%+v", facts)
		}
		var payload struct {
			Summary string `json:"summary"`
			Detail  string `json:"detail"`
		}
		if err := json.Unmarshal(conclusion.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(payload.Summary, "无中高危可行方向：") || payload.Detail != reason {
			t.Errorf("结论事实的内容不对：%+v", payload)
		}
		origin, err := tools.ts.OriginFactID()
		if err != nil {
			t.Fatal(err)
		}
		edges, err := tools.ts.EdgesTouching([]int64{conclusion.ID})
		if err != nil {
			t.Fatal(err)
		}
		linked := false
		for _, e := range edges {
			if e.From == origin && e.Rel == db.RelDerivedFrom && e.To == conclusion.ID {
				linked = true
			}
		}
		if !linked {
			t.Errorf("结论事实 #%d 没有挂在起点事实 #%d 之下：%v", conclusion.ID, origin, edges)
		}
	})
	t.Run("收束之后：再收束、再派发都被拒绝", func(t *testing.T) {
		tools, _ := concludeFixture(t)
		callTool(t, concludeTool(t, tools), `{"reason":"已无可行方向"}`)
		if res, text := callTool(t, concludeTool(t, tools), `{"reason":"再收一次"}`); !res.IsError || !strings.Contains(text, "已收束") {
			t.Errorf("重复收束应被拒绝，实际 isError=%v %q", res.IsError, text)
		}
		before := len(statesOf(t, tools, db.KindIntent))
		res, text := addIntentJSON(t, tools, `{"summary":"g","priority":9}`)
		if !res.IsError || !strings.Contains(text, "已收束") {
			t.Errorf("收束后不该还能派发，实际 isError=%v %q", res.IsError, text)
		}
		if after := len(statesOf(t, tools, db.KindIntent)); after != before {
			t.Errorf("收束后多出了意图：%d → %d", before, after)
		}
	})
}

// 库出错时回给规划器的是一句固定的重试提示：库的原始错误里有表名、约束名、驱动报错，只进日志、
// 不回给模型（与 add_poc / search_poc 同一口径）。
func TestConcludeToolDoesNotLeakStoreErrors(t *testing.T) {
	tools, _, pg := concludeFixtureOnDB(t)
	tool := concludeTool(t, tools)
	// 夹具已经是「可以收束」的样子；把库关掉，收束的写入必然失败。
	if err := pg.Close(); err != nil {
		t.Fatal(err)
	}

	res, text := callTool(t, tool, `{"reason":"排除了所有方向"}`)
	if !res.IsError {
		t.Fatalf("写入失败应当作错误结果回给模型，实际 isError=%v %q", res.IsError, text)
	}
	if strings.Contains(text, "database is closed") || strings.Contains(text, "sql:") {
		t.Fatalf("库的原始错误不该回给模型：%q", text)
	}
	if !strings.Contains(text, "重试") {
		t.Fatalf("应当提示可以重试：%q", text)
	}
	if tools.concluded != "" {
		t.Fatalf("写入失败不该标记已收束：%q", tools.concluded)
	}
}

func TestPlanOutcome(t *testing.T) {
	t.Run("没收束：照目标达成的原样", func(t *testing.T) {
		tsx := &ToolSet{GoalMet: true, Reason: "所有目标均已 met"}
		if met, reason := planOutcome(tsx); !met || reason != "所有目标均已 met" {
			t.Errorf("met=%v reason=%q", met, reason)
		}
	})
	t.Run("收束了：回 met，理由是收束说明（引擎据此把任务落 done，不等心跳）", func(t *testing.T) {
		tsx := &ToolSet{concluded: "已收束：范围内无中高危可行方向（停止 0 条未开始意图，放弃 1 个目标）"}
		if met, reason := planOutcome(tsx); !met || reason != tsx.concluded {
			t.Errorf("met=%v reason=%q", met, reason)
		}
	})
	t.Run("都没发生：不回 met", func(t *testing.T) {
		if met, _ := planOutcome(&ToolSet{}); met {
			t.Error("什么都没发生时不该回 met")
		}
	})
}

// ---- 规划轮的收官判定：走真实 Plan，假模型第一次请求就调收束工具 ----

// concludeScriptedProvider 第一次请求发起一次 conclude_no_high_impact；之后每次请求交给 after。
func concludeScriptedProvider(after func(yield func(llm.StreamEvent, error) bool)) captureUsageProvider {
	turn := 0
	return captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		turn++
		if turn > 1 {
			after(yield)
			return
		}
		for _, ev := range []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: "conclude-1", ToolName: "conclude_no_high_impact"},
			{Type: llm.SEToolInputJSON, Text: `{"reason":"登录接口参数化查询无注入点；后台无弱口令"}`},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		} {
			if !yield(ev, nil) {
				return
			}
		}
	}}
}

func endTurn(yield func(llm.StreamEvent, error) bool) {
	for _, ev := range []llm.StreamEvent{
		{Type: llm.SETextDelta, Text: "已无可行方向"},
		{Type: llm.SEMessageDelta, StopReason: "end_turn"},
		{Type: llm.SEMessageStop},
	} {
		if !yield(ev, nil) {
			return
		}
	}
}

// planFixture 是「只做中高危」的任务：一个 open 目标、一条未开始的中危意图、一条已经跑完的意图。
type planFixture struct {
	taskID int64
	ts     *db.ExplorationStore
	goal   int64
	intent int64
}

func newPlanFixture(t *testing.T) planFixture {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("impact gate", "找出可利用的高危问题", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	goal, err := ts.AddNode(db.KindGoal, map[string]any{"summary": "找出可利用的高危问题"}, 0, "open", "user", nil)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := ts.AddIntent(map[string]any{"summary": "验证登录接口的注入"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	done, err := ts.AddIntent(map[string]any{"summary": "已完成的指纹识别"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.SetIntentState(done, "done"); err != nil {
		t.Fatal(err)
	}
	return planFixture{taskID: task.ID, ts: ts, goal: goal, intent: intent}
}

func (f planFixture) state(t *testing.T, id int64) string {
	t.Helper()
	n, err := f.ts.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("node %d: n=%v err=%v", id, n, err)
	}
	return n.State
}

// runPlan 用给定的假模型跑一轮规划，返回 Plan 的结果与规划器活动。
func runPlan(t *testing.T, f planFixture, provider captureUsageProvider) (bool, string, error, []db.Activity) {
	t.Helper()
	defer profileNetStubAugment(t)()
	p := NewPlanner(provider, "test-model", t.TempDir(), nil, 0, 3)
	p.SetSrcLowGate(func() bool { return true })
	var activities []db.Activity
	met, reason, err := p.Plan(t.Context(), f.taskID, nil, f.ts, "找出可利用的高危问题", nil, func(a db.Activity) {
		activities = append(activities, a)
	})
	return met, reason, err, activities
}

func TestPlanEndsTheTaskAfterConclude(t *testing.T) {
	t.Run("收束后回 met：理由是收束说明，活动里留一条「已收束」，图上意图停掉、目标放弃", func(t *testing.T) {
		f := newPlanFixture(t)
		met, reason, err, activities := runPlan(t, f, concludeScriptedProvider(endTurn))
		if err != nil {
			t.Fatalf("planner.Plan: %v", err)
		}
		if !met || !strings.Contains(reason, "已收束：范围内无中高危可行方向（停止 1 条未开始意图，放弃 1 个目标）") {
			t.Fatalf("met=%v reason=%q", met, reason)
		}
		var noted bool
		for _, a := range activities {
			if a.Worker == "planner" && a.Kind == "text" && strings.HasPrefix(a.Summary, "已收束：范围内无中高危可行方向") {
				noted = true
			}
		}
		if !noted {
			t.Errorf("规划器活动里没有收束说明：%+v", activities)
		}
		if got := f.state(t, f.intent); got != "stopped" {
			t.Errorf("意图状态 = %q，期望 stopped", got)
		}
		if got := f.state(t, f.goal); got != "abandoned" {
			t.Errorf("目标状态 = %q，期望 abandoned", got)
		}
	})
	t.Run("收束后模型续写失败：照样回 met（收束已落库，不让任务挂着等下一次唤醒）", func(t *testing.T) {
		f := newPlanFixture(t)
		_, reason, err, _ := runPlan(t, f, concludeScriptedProvider(func(yield func(llm.StreamEvent, error) bool) {
			yield(llm.StreamEvent{}, errors.New("上游断流"))
		}))
		if err != nil || !strings.HasPrefix(reason, "已收束：") {
			t.Fatalf("err=%v reason=%q", err, reason)
		}
		if got := f.state(t, f.goal); got != "abandoned" {
			t.Errorf("目标状态 = %q，期望 abandoned", got)
		}
	})
	t.Run("没调收束工具的规划轮照旧：不回 met，意图与目标原样，没有收束活动", func(t *testing.T) {
		f := newPlanFixture(t)
		plain := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) { endTurn(yield) }}
		met, _, err, activities := runPlan(t, f, plain)
		if err != nil {
			t.Fatalf("planner.Plan: %v", err)
		}
		if met {
			t.Error("没判目标达成、也没收束，不该回 met")
		}
		for _, a := range activities {
			if strings.HasPrefix(a.Summary, "已收束：") {
				t.Errorf("没收束却出现了收束活动：%q", a.Summary)
			}
		}
		if got := f.state(t, f.intent); got != "open" {
			t.Errorf("意图状态 = %q，期望 open", got)
		}
		if got := f.state(t, f.goal); got != "open" {
			t.Errorf("目标状态 = %q，期望 open", got)
		}
	})
}

// ---- 影响优先文案：闸的说明走系统提示（内置工具的描述会被 tools 行覆盖，放在那里模型看不到） ----

func fakeTools(names ...string) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(names))
	for _, n := range names {
		out = append(out, profileFakeTool(n))
	}
	return out
}

func TestImpactGuidance(t *testing.T) {
	const marker = "【只做中高危"
	t.Run("闸关：规划器与 worker 都不出现", func(t *testing.T) {
		tools, _ := gatedToolSet(t, false)
		all := fakeTools("add_intent", "report_finding", "record_fact", "conclude_no_high_impact")
		if got := tools.impactGuidance("planner", all) + tools.impactGuidance("worker", all); got != "" {
			t.Fatalf("闸关时不该有影响优先文案：%q", got)
		}
	})
	t.Run("主 agent 的直投工具集没有注入判定：不出现", func(t *testing.T) {
		tools := NewToolSet(nil, "")
		if got := tools.impactGuidance("planner", fakeTools("add_intent")); got != "" {
			t.Fatalf("没有判定时不该有影响优先文案：%q", got)
		}
	})
	t.Run("规划器：定级、上报、收尾三句都在", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		got := tools.impactGuidance("planner", fakeTools("add_intent", "report_finding", "record_fact", "conclude_no_high_impact"))
		for _, want := range []string{
			marker, "可能造成实际危害的方向",
			"add_intent 的 priority 必须显式给", "medium=5、high=7、critical=9", "整条链的最终影响",
			"low 不入库", "门槛是过滤条件，不是定级依据", "严禁为了通过门槛上调级别", "record_fact",
			"conclude_no_high_impact 收束任务", "至少跑过一条意图", "不要为了不空转硬派低危意图",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("规划器的影响优先文案应包含 %q：\n%s", want, got)
			}
		}
	})
	t.Run("规划器：没装配的工具不提", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		all := []string{"add_intent", "report_finding", "record_fact", "conclude_no_high_impact"}
		for _, missing := range all {
			var kept []string
			for _, n := range all {
				if n != missing {
					kept = append(kept, n)
				}
			}
			if got := tools.impactGuidance("planner", fakeTools(kept...)); strings.Contains(got, missing) {
				t.Errorf("最终工具表里没有 %s，文案却提到了它：\n%s", missing, got)
			}
		}
	})
	t.Run("worker：只讲上报口径，不提派发与收束", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		got := tools.impactGuidance("worker", fakeTools("report_finding", "record_fact", "add_intent", "conclude_no_high_impact"))
		for _, want := range []string{marker, "如实定级", "门槛是过滤条件，不是定级依据", "严禁", "record_fact"} {
			if !strings.Contains(got, want) {
				t.Errorf("worker 的影响优先文案应包含 %q：\n%s", want, got)
			}
		}
		for _, unwanted := range []string{"add_intent", "conclude_no_high_impact"} {
			if strings.Contains(got, unwanted) {
				t.Errorf("worker 的影响优先文案不该提 %q：\n%s", unwanted, got)
			}
		}
	})
	t.Run("worker：没有 report_finding 就整段不出现", func(t *testing.T) {
		tools, _ := gatedToolSet(t, true)
		if got := tools.impactGuidance("worker", fakeTools("record_fact")); got != "" {
			t.Fatalf("worker 没有 report_finding 时不该有影响优先文案：%q", got)
		}
	})
}

// systemRecorderProvider 记下第一次模型请求收到的系统提示与工具名，然后正常回一轮 end_turn。
type systemRecorderProvider struct {
	system string
	tools  []string
}

func (p *systemRecorderProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	if p.system == "" {
		p.system = strings.Join(req.System, "\n")
		for _, tool := range req.Tools {
			p.tools = append(p.tools, tool.Name)
		}
	}
	return func(yield func(llm.StreamEvent, error) bool) { endTurn(yield) }
}

func (p *systemRecorderProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// TestImpactGuidanceReachesTheSystemPrompt 走真实构造路径（Plan / worker.Execute），用假模型抓它实际
// 收到的系统提示与工具表：闸开时规划器与 worker 各有一段、收束工具在规划器的工具表里；闸关时都没有。
func TestImpactGuidanceReachesTheSystemPrompt(t *testing.T) {
	defer profileNetStubAugment(t)()
	const marker = "【只做中高危"

	plannerPrompt := func(t *testing.T, gated bool) (string, []string) {
		t.Helper()
		f := newPlanFixture(t)
		rec := &systemRecorderProvider{}
		p := NewPlanner(rec, "test-model", t.TempDir(), nil, 0, 3)
		p.SetSrcLowGate(func() bool { return gated })
		if _, _, err := p.Plan(t.Context(), f.taskID, nil, f.ts, "找出可利用的高危问题", nil, nil); err != nil {
			t.Fatalf("planner.Plan: %v", err)
		}
		return rec.system, rec.tools
	}
	t.Run("规划器：闸开时系统提示里有，收束工具在工具表里", func(t *testing.T) {
		sys, toolNames := plannerPrompt(t, true)
		if !strings.Contains(sys, marker) || !strings.Contains(sys, "conclude_no_high_impact 收束任务") {
			t.Fatalf("闸开的规划器系统提示里没有影响优先文案：\n%s", sys)
		}
		if !slices.Contains(toolNames, "conclude_no_high_impact") {
			t.Fatalf("闸开的规划器工具表里没有收束工具：%v", toolNames)
		}
	})
	t.Run("规划器：闸关时没有，收束工具也不在", func(t *testing.T) {
		sys, toolNames := plannerPrompt(t, false)
		if strings.Contains(sys, marker) {
			t.Fatalf("闸关的规划器系统提示里出现了影响优先文案：\n%s", sys)
		}
		if slices.Contains(toolNames, "conclude_no_high_impact") {
			t.Fatalf("闸关的规划器拿到了收束工具：%v", toolNames)
		}
	})

	workerPrompt := func(t *testing.T, gated bool) string {
		t.Helper()
		_, ts, expID, intent := profileNetStore(t)
		rec := &systemRecorderProvider{}
		w := NewWorker(rec, "test-model", t.TempDir(), nil, 0, 3)
		w.SetSrcLowGate(func() bool { return gated })
		w.SetRunTimeout(30 * time.Second)
		if _, _, err := w.Execute(t.Context(), "worker", expID, nil, ts, intent, nil, nil, nil, nil); err != nil {
			t.Fatalf("worker.Execute: %v", err)
		}
		return rec.system
	}
	t.Run("worker：闸开时系统提示里有", func(t *testing.T) {
		if sys := workerPrompt(t, true); !strings.Contains(sys, marker) || !strings.Contains(sys, "严禁") {
			t.Fatalf("闸开的 worker 系统提示里没有影响优先文案：\n%s", sys)
		}
	})
	t.Run("worker：闸关时没有", func(t *testing.T) {
		if sys := workerPrompt(t, false); strings.Contains(sys, marker) {
			t.Fatalf("闸关的 worker 系统提示里出现了影响优先文案：\n%s", sys)
		}
	})
}
