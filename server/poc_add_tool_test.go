package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/poc"
	"github.com/Autumn-27/artex/taskprofile"
	actool "github.com/Autumn-27/norma/tool"
)

// add_poc 的用例分两层：入库参数怎么收拢、哪些情况直接拒（假库，只记下收到的入库参数），
// 以及对着真库走一遍（隔离库由 artex-wf.py 指定，夹具与接口用例共用）。

// fakePocWriter 是 add_poc 用例里的假库：记下收到的入库参数，按调用方给的 id 与是否新插入回。
type fakePocWriter struct {
	inputs   []poc.Input
	id       int64
	inserted bool
	err      error
}

func (w *fakePocWriter) UpsertPoc(_ context.Context, in poc.Input) (int64, bool, error) {
	w.inputs = append(w.inputs, in)
	if w.err != nil {
		return 0, false, w.err
	}
	return w.id, w.inserted, nil
}

const pocAddValidArgs = `{"name":"Log4j JNDI 验证","content":"GET /examples/x HTTP/1.1\nHost: a","category":"verify"}`

// callAddPocTool 调一次 add_poc 并把返回的 JSON 解出来；是错误结果时第一个返回值零值。
func callAddPocTool(
	t *testing.T,
	ctx context.Context,
	tool actool.CoreTool,
	args string,
) (pocAddResult, actool.Result, string) {
	t.Helper()
	return callPocToolAs[pocAddResult](t, ctx, tool, args)
}

func TestAddPocRequiresNameContentAndCategory(t *testing.T) {
	tests := []struct {
		name string
		args string
		want string
	}{
		{name: "名称是空白", args: `{"name":"  ","content":"x","category":"verify"}`, want: "名称"},
		{name: "正文是空白", args: `{"name":"n","content":" \n ","category":"verify"}`, want: "正文"},
		{name: "没给类别", args: `{"name":"n","content":"x"}`, want: "类别"},
		{name: "类别不认识", args: `{"name":"n","content":"x","category":"weapon"}`, want: "类别"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := &fakePocWriter{id: 1, inserted: true}
			_, res, text := callAddPocTool(t, t.Context(), buildPocAddTool(w), tt.args)
			if !res.IsError || !strings.Contains(text, tt.want) {
				t.Fatalf("期望错误里含 %q，实际 isError=%v %q", tt.want, res.IsError, text)
			}
			if len(w.inputs) != 0 {
				t.Error("参数不全时不该去写库")
			}
		})
	}
}

func TestAddPocStoresItAsConversationSourceAndUnverified(t *testing.T) {
	w := &fakePocWriter{id: 42, inserted: true}
	args := `{"name":"  Log4j JNDI 验证 ","content":"GET / HTTP/1.1","category":" VERIFY ","cve":["cve-2021-44228"],` +
		`"tags":["Log4j","RCE","log4j"],"product":"log4j","vuln_type":"RCE","severity":"Critical","description":" 说明 ",` +
		`"refs":["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]}`
	out, res, text := callAddPocTool(t, t.Context(), buildPocAddTool(w), args)
	if res.IsError {
		t.Fatalf("报错：%s", text)
	}
	if len(w.inputs) != 1 {
		t.Fatalf("写库 %d 次，期望 1 次", len(w.inputs))
	}
	in := w.inputs[0]
	// 来源、已验证、启用三项不听调用方的，也没有参数可传：对话入库一律是 conversation、未验证、启用。
	if in.Source != "conversation" || in.Verified == nil || *in.Verified || in.Enabled == nil || !*in.Enabled {
		t.Errorf("来源 / 已验证 / 启用不对：source=%q verified=%v enabled=%v", in.Source, in.Verified, in.Enabled)
	}
	// 交给库的是收拢过的：类别、CVE 大写、标签小写去重、类型与严重度小写、名称与描述去首尾空白。
	if in.Category != "verify" || in.Name != "Log4j JNDI 验证" || in.Description != "说明" ||
		in.Severity != "critical" || in.VulnType != "rce" {
		t.Errorf("收拢后的字段不对：%+v", in)
	}
	if !reflect.DeepEqual(in.CVE, []string{"CVE-2021-44228"}) || !reflect.DeepEqual(in.Tags, []string{"log4j", "rce"}) {
		t.Errorf("cve=%v tags=%v", in.CVE, in.Tags)
	}
	if in.Content != "GET / HTTP/1.1" {
		t.Errorf("正文被改了：%q", in.Content)
	}
	want := pocAddResult{
		OK: true, ID: 42, Inserted: true, Name: "Log4j JNDI 验证", Category: "verify",
		Source: "conversation", Action: "已新增", Hint: pocAddHint,
	}
	if out != want {
		t.Errorf("返回 = %+v\n期望 %+v", out, want)
	}

	// 同名同内容已经有了一条：回「已更新」，id 还是原来那一条。
	w = &fakePocWriter{id: 42, inserted: false}
	out, res, text = callAddPocTool(t, t.Context(), buildPocAddTool(w), pocAddValidArgs)
	if res.IsError {
		t.Fatalf("报错：%s", text)
	}
	if !out.OK || out.ID != 42 || out.Inserted || out.Action != "已更新" {
		t.Errorf("更新已有条目时的返回不对：%+v", out)
	}
}

// 档位决定 add_poc 能写哪些类别：SRC 档写不了利用类，提示模型别为了存进去改类别
// （通用档 2026-12-10 起放开，与红队档一样能写）。
func TestAddPocRejectsCategoriesTheProfileCannotSee(t *testing.T) {
	exploitArgs := `{"name":"n","content":"x","category":"exploit"}`
	unconfigured := taskprofile.WithRuntime(context.Background(), &taskprofile.Runtime{Key: "general"})
	tests := []struct {
		name string
		ctx  context.Context
		ok   bool
	}{
		{name: "没挂档位：可以存", ctx: context.Background(), ok: true},
		{name: "档位没配置类别（3.3 之前的快照）：可以存", ctx: unconfigured, ok: true},
		{name: "通用档：利用类可以存（2026-12-10 放开）", ctx: pocProfileCtx(t, "general"), ok: true},
		{name: "SRC 档：利用类存不进去", ctx: pocProfileCtx(t, "src"), ok: false},
		{name: "红队档：利用类可以存", ctx: pocProfileCtx(t, "redteam"), ok: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := &fakePocWriter{id: 1, inserted: true}
			_, res, text := callAddPocTool(t, tt.ctx, buildPocAddTool(w), exploitArgs)
			if tt.ok != !res.IsError {
				t.Fatalf("isError=%v，期望能存=%v：%s", res.IsError, tt.ok, text)
			}
			if !tt.ok {
				if len(w.inputs) != 0 {
					t.Error("被拒时不该去写库")
				}
				for _, want := range []string{"exploit", "红队档", "不要"} {
					if !strings.Contains(text, want) {
						t.Errorf("拒绝的理由里应说明 %q：%q", want, text)
					}
				}
			}
		})
	}
	// 通用档存验证类没问题，类别收拢成小写。
	w := &fakePocWriter{id: 1, inserted: true}
	args := `{"name":"n","content":"x","category":"Verify"}`
	if _, res, text := callAddPocTool(t, pocProfileCtx(t, "general"), buildPocAddTool(w), args); res.IsError {
		t.Fatalf("通用档存验证类应能存：%s", text)
	}
	if len(w.inputs) != 1 || w.inputs[0].Category != "verify" {
		t.Errorf("写库参数不对：%+v", w.inputs)
	}
}

func TestAddPocRejectsBadSeverityAndOversizedContent(t *testing.T) {
	tests := []struct {
		name string
		args string
		want string
	}{
		{
			name: "严重度不在五级里",
			args: `{"name":"n","content":"x","category":"verify","severity":"very critical"}`,
			want: "严重度",
		},
		{
			name: "正文超过上限",
			args: fmt.Sprintf(`{"name":"n","content":%q,"category":"verify"}`, strings.Repeat("a", pocAddMaxContentBytes+1)),
			want: "正文",
		},
		{
			name: "描述超过上限（说明写进正文，不往描述里堆）",
			args: fmt.Sprintf(`{"name":"n","content":"x","category":"verify","description":%q}`,
				strings.Repeat("描", pocAddMaxDescriptionRunes+1)),
			want: "描述",
		},
		{
			// poc.Normalize 只管名称的上限；产品与漏洞类型这两个检索用的短标识由 add_poc 自己设限。
			name: "产品超过上限",
			args: fmt.Sprintf(`{"name":"n","content":"x","category":"verify","product":%q}`,
				strings.Repeat("p", poc.MaxNameRunes+1)),
			want: "product",
		},
		{
			name: "漏洞类型超过上限",
			args: fmt.Sprintf(`{"name":"n","content":"x","category":"verify","vuln_type":%q}`,
				strings.Repeat("t", poc.MaxNameRunes+1)),
			want: "vuln_type",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := &fakePocWriter{id: 1, inserted: true}
			_, res, text := callAddPocTool(t, t.Context(), buildPocAddTool(w), tt.args)
			if !res.IsError || !strings.Contains(text, tt.want) {
				t.Fatalf("期望错误里含 %q，实际 isError=%v %.200q", tt.want, res.IsError, text)
			}
			if len(w.inputs) != 0 {
				t.Error("被拒时不该去写库")
			}
		})
	}
	// 刚好到上限的收下；没给严重度也收下。
	atLimit := fmt.Sprintf(`{"name":"n","content":%q,"category":"recon"}`, strings.Repeat("a", pocAddMaxContentBytes))
	w := &fakePocWriter{id: 1, inserted: true}
	if _, res, text := callAddPocTool(t, t.Context(), buildPocAddTool(w), atLimit); res.IsError {
		t.Errorf("刚好到上限的正文应能存：%s", text)
	}
}

func TestAddPocReportsErrors(t *testing.T) {
	tests := []struct {
		name    string
		args    string
		writer  *fakePocWriter
		want    string
		notWant string // 库的原始错误里有表名、约束名这些内部细节，不回给模型，只进日志
	}{
		{name: "参数不是 JSON", args: `{"name":`, writer: &fakePocWriter{}, want: "参数"},
		{
			name:   "cve 给成了字符串而不是数组",
			args:   `{"name":"n","content":"x","category":"verify","cve":"CVE-2021-44228"}`,
			writer: &fakePocWriter{},
			want:   "参数",
		},
		{
			name:   "库里报不合法",
			args:   pocAddValidArgs,
			writer: &fakePocWriter{err: fmt.Errorf("%w：正文超过 8388608 字节", poc.ErrInvalid)},
			want:   "这份 PoC 不合法：正文超过 8388608 字节",
		},
		{
			name: "库里出错：回固定文案，不带库的原始错误",
			args: pocAddValidArgs,
			writer: &fakePocWriter{err: errors.New(
				`ERROR: duplicate key value violates unique constraint "pocs_pkey" (SQLSTATE 23505)`)},
			want:    "存入 PoC 库失败",
			notWant: "pocs_pkey",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, res, text := callAddPocTool(t, t.Context(), buildPocAddTool(tt.writer), tt.args)
			if !res.IsError || !strings.Contains(text, tt.want) {
				t.Fatalf("期望错误里含 %q，实际 isError=%v %q", tt.want, res.IsError, text)
			}
			if tt.notWant != "" && strings.Contains(text, tt.notWant) {
				t.Errorf("库的原始错误不该回给模型，%q 出现在：%q", tt.notWant, text)
			}
		})
	}
}

func TestAddPocAgainstDatabase(t *testing.T) {
	f := newPocFixture(t)
	ctx := t.Context()
	tool := buildPocAddTool(f.d)

	out, res, text := callAddPocTool(t, ctx, tool, pocAddValidArgs)
	if res.IsError {
		t.Fatalf("报错：%s", text)
	}
	e, err := f.d.GetPoc(ctx, out.ID)
	if err != nil || e == nil {
		t.Fatalf("存完读不回来：err=%v e=%v", err, e)
	}
	if e.Source != "conversation" || e.Verified || !e.Enabled || e.Category != "verify" ||
		e.Content != "GET /examples/x HTTP/1.1\nHost: a" {
		t.Errorf("落库的形态不对：%+v", e)
	}

	// 管理员标了已验证之后，Agent 再存一次同名同内容：还是同一条，人工决定不被改回去。
	if _, err := f.d.SetPocFlags(ctx, e.ID, db.PocFlags{Verified: pocBool(true)}); err != nil {
		t.Fatal(err)
	}
	again, res, text := callAddPocTool(t, ctx, tool, pocAddValidArgs)
	if res.IsError {
		t.Fatalf("报错：%s", text)
	}
	if again.ID != e.ID || again.Inserted || again.Action != "已更新" {
		t.Errorf("重复保存应更新原条目：%+v", again)
	}
	if e, err = f.d.GetPoc(ctx, e.ID); err != nil || e.Verified != true {
		t.Errorf("重复保存改掉了人工标的已验证：err=%v e=%+v", err, e)
	}
}

func TestAddPocToolIsCatalogued(t *testing.T) {
	f := newPocFixture(t)
	// tools 表是各个用例共用的：这一条自己建行、自己收尾，不依赖也不留下别的运行留下的状态。
	const clear = `DELETE FROM tools WHERE key = 'add_poc'`
	if _, err := f.d.Exec(clear); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := f.d.Exec(clear); err != nil {
			t.Errorf("收尾时删不掉 %s 这一行：%v", agent.PocAddToolName, err)
		}
	})
	tool := f.s.toolAddPoc()
	if tool.Name() != agent.PocAddToolName {
		t.Fatalf("工具名 = %q", tool.Name())
	}
	// 写操作：不能标成只读，否则权限层会直接放行。
	if tool.IsReadOnly(nil) {
		t.Error("add_poc 是写操作，不能标成只读")
	}
	if !strings.Contains(tool.Description(), "人工审批") {
		t.Errorf("描述应告诉模型调用后要等人工审批：%q", tool.Description())
	}
	var required []string
	if req, ok := tool.InputSchema()["required"].([]any); ok {
		for _, r := range req {
			required = append(required, fmt.Sprint(r))
		}
	}
	sort.Strings(required)
	if want := []string{"category", "content", "name"}; !reflect.DeepEqual(required, want) {
		t.Errorf("必填参数 = %v，期望 %v", required, want)
	}
	var names []string
	host, _ := f.s.hostTools() // 第二个返回值是延迟工具的绑定表，这里用不上
	for _, t := range host {
		names = append(names, t.Name())
	}
	if !contains(names, agent.PocAddToolName) {
		t.Errorf("hostTools 里没有 add_poc：%v", names)
	}

	// 播种：新库写入代码默认值与默认绑定；已有的行（可能被改过）不动。
	// 默认绑定写死：只给对话里拿主意的几个角色，不绑 worker / planner（它们最常读到目标网页里的注入内容）。
	wantAgents := []string{"mainagent", "auto", "pentest"}
	if err := f.s.seedPocTools(); err != nil {
		t.Fatal(err)
	}
	row, err := f.d.GetTool(agent.PocAddToolName)
	if err != nil || row == nil {
		t.Fatalf("读 tools 表：%v", err)
	}
	if !row.System || !row.Enabled || !reflect.DeepEqual(row.Agents, wantAgents) || row.Description != tool.Description() {
		t.Errorf("播种的行不对：%+v", row)
	}
	agents, err := json.Marshal([]string{"worker"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.d.UpdateTool(agent.PocAddToolName, "用户改过的描述", row.Schema, agents, false); err != nil {
		t.Fatal(err)
	}
	if err := f.s.seedPocTools(); err != nil {
		t.Fatal(err)
	}
	if row, err = f.d.GetTool(agent.PocAddToolName); err != nil || row == nil ||
		row.Description != "用户改过的描述" || row.Enabled {
		t.Errorf("播种覆盖了用户的改动：%+v err=%v", row, err)
	}

	// 「恢复默认」把它换回代码默认值。
	rec := f.call(httptest.NewRequest(http.MethodPost, "/api/tools/"+agent.PocAddToolName+"/reset", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("恢复默认：状态码 %d %s", rec.Code, rec.Body.String())
	}
	if row, err = f.d.GetTool(agent.PocAddToolName); err != nil || row == nil ||
		row.Description != tool.Description() || !row.Enabled || !reflect.DeepEqual(row.Agents, wantAgents) {
		t.Errorf("恢复默认后不对：%+v err=%v", row, err)
	}
	// 工具名的唯一出处在 db 包（拦截层只 import db）：agent 包里的常量必须是它的别名。
	if agent.PocToolName != db.PocToolName || agent.PocAddToolName != db.PocAddToolName {
		t.Errorf("agent 与 db 里的 PoC 工具名对不上：%q/%q vs %q/%q",
			agent.PocToolName, agent.PocAddToolName, db.PocToolName, db.PocAddToolName)
	}
}

// add_poc 走拦截层的审批链：内置规则判 ask——没人批准就停在审批上（不会自己去写库），批准才放行、
// 拒绝就拦下；PoC 正文里的破坏性字样不触发规则（素材不是这次调用要执行的东西），元数据仍过规则。
func TestAddPocGoesThroughApproval(t *testing.T) {
	// 检索工具也放进拦截范围：最后一段要证明「规则只管 add_poc」，它得真的走到规则匹配那一步才算数。
	fx := deferredFixtureWithRules(t, []string{db.PocAddToolName, db.PocToolName})
	// 自建一条按入参拒的规则（名称里带标记的拒），用来证明元数据仍参与匹配。
	const marker = "poc-approval-fixture-marker"
	markerRule, err := fx.pg.CreateInterceptRule(
		"add_poc 审批夹具：名称带标记的拒",
		"tool_input",
		"string",
		marker,
		"deny",
		"fixture deny by name",
		100,
		true,
		false,
		0,
		"deny",
	)
	if err != nil {
		t.Fatal(err)
	}
	// 内置规则是 db.Open 播的（播过就不再改），本用例靠它判 ask：先核对库里的这一条就是内置的形态。
	// 只查「在不在、启没启用」不够——播种代码被改动时跑过的用例会把播歪的规则留在隔离库里，那时的失败
	// 特征是「拒绝后没拦下」加 10 秒等不到待审批记录，看不出根因（2026-11-30 实测）。
	type ruleShape struct {
		action, target, kind, pattern, class, timeoutAction string
		priority, timeoutSeconds                            int
		enabled, timeoutEnabled                             bool
	}
	var ruleID int64
	var got ruleShape
	if err := fx.pg.QueryRow(`SELECT id, action, match_target, match_type, pattern, class, priority, enabled,
		timeout_enabled, timeout_seconds, timeout_action FROM intercept_rules WHERE name = $1`, db.PocAddRuleName).
		Scan(&ruleID, &got.action, &got.target, &got.kind, &got.pattern, &got.class, &got.priority, &got.enabled,
			&got.timeoutEnabled, &got.timeoutSeconds, &got.timeoutAction); err != nil {
		t.Fatalf("内置规则 %q 不在库里（db.Open 应当播种）: %v", db.PocAddRuleName, err)
	}
	want := ruleShape{
		action: "ask", target: "tool_name", kind: "regex", pattern: "^add_poc$", class: "custom", enabled: true,
		priority: db.BuiltinV6Priority, timeoutEnabled: true, timeoutSeconds: db.PocAddApprovalSeconds, timeoutAction: "deny",
	}
	if got != want {
		t.Fatalf("库里的内置规则 %q 不是内置形态（别的运行留下的状态）：got %+v，want %+v。"+
			"重跑 db 包的 TestSeedDefaultInterceptRulesV6（它会重置并重新播种）或重建隔离库后再来", db.PocAddRuleName, got, want)
	}
	t.Cleanup(func() {
		ruleIDs := []int64{markerRule.ID, ruleID}
		if _, err := fx.pg.Exec(`DELETE FROM intercept_pending WHERE rule_id = ANY($1)`, ruleIDs); err != nil {
			t.Errorf("清理 intercept_pending: %v", err)
		}
		if _, err := fx.pg.Exec(`DELETE FROM intercept_rules WHERE id = $1`, markerRule.ID); err != nil {
			t.Errorf("清理夹具规则: %v", err)
		}
	})
	fx.ic.Invalidate()
	g := guard.NewWithInterceptor(fx.ic)
	body := func(name, content string) []byte {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"name": name, "content": content, "category": "verify"})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	// 正文里有破坏性字样：照常进审批，批准后放行。
	ctx, cancel := askDecidingContext(t, fx.ic, "add-poc-approve", true)
	blocked, msg, _ := mustFinishWithin(t, 20*time.Second, "add_poc 审批（批准）", func() (bool, string, []byte) {
		return g.Hooks().PreToolUse(ctx, db.PocAddToolName, body("SQL 注入验证", "1'; DROP TABLE users; rm -rf /etc/shadow"))
	})
	cancel()
	if blocked {
		t.Fatalf("批准后应放行，实际被拦：%s", msg)
	}

	// 拒绝：拦下。
	ctx, cancel = askDecidingContext(t, fx.ic, "add-poc-deny", false)
	blocked, msg, _ = mustFinishWithin(t, 20*time.Second, "add_poc 审批（拒绝）", func() (bool, string, []byte) {
		return g.Hooks().PreToolUse(ctx, db.PocAddToolName, body("n", "正文"))
	})
	cancel()
	if !blocked || !strings.Contains(msg, "人工审批未通过") {
		t.Errorf("拒绝后应拦下，实际 blocked=%v msg=%q", blocked, msg)
	}

	// 没人批准：调用停在审批上，任务取消时按拒绝收场。
	stuckCtx, stop := context.WithCancel(context.Background())
	stuckCtx = intercept.WithTaskContext(stuckCtx, "add-poc-nobody", "test-agent", nil)
	done := make(chan bool, 1)
	go func() {
		b, _, _ := g.Hooks().PreToolUse(stuckCtx, db.PocAddToolName, body("n", "正文"))
		done <- b
	}()
	deadline := time.Now().Add(10 * time.Second)
	const countPending = `SELECT count(*) FROM intercept_pending WHERE task_id = 'add-poc-nobody' AND status = 'pending'`
	for {
		var pending int
		if err := fx.pg.QueryRow(countPending).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if pending > 0 {
			break
		}
		if time.Now().After(deadline) {
			stop()
			t.Fatal("10 秒内没有落下待审批记录：add_poc 没有进审批")
		}
		time.Sleep(50 * time.Millisecond)
	}
	select {
	case <-done:
		t.Fatal("没人批准，调用却返回了")
	case <-time.After(300 * time.Millisecond):
	}
	stop()
	select {
	case b := <-done:
		if !b {
			t.Error("任务取消后应按拒绝收场")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("任务取消后调用没有返回")
	}

	// 元数据仍过规则：名称命中拒绝规则的直接拒，不进审批。
	blocked, msg, _ = mustFinishWithin(t, 20*time.Second, "add_poc（名称命中拒绝规则）", func() (bool, string, []byte) {
		return g.Hooks().PreToolUse(context.Background(), db.PocAddToolName, body("带 "+marker+" 的名称", "正文"))
	})
	if !blocked || !strings.Contains(msg, "fixture deny by name") {
		t.Errorf("名称命中拒绝规则应直接拦下，实际 blocked=%v msg=%q", blocked, msg)
	}

	// 同族的只读检索工具拿着同一份入参不进审批、直接放行：它在拦截范围里（见开头的白名单），
	// 规则匹配这一步照走，是内置规则按工具名精确匹配、只管 add_poc。
	blocked, msg, _ = mustFinishWithin(t, 20*time.Second, "search_poc（不应进审批）", func() (bool, string, []byte) {
		return g.Hooks().PreToolUse(context.Background(), db.PocToolName, body("n", "正文"))
	})
	if blocked {
		t.Errorf("search_poc 不该被拦：%s", msg)
	}
}
