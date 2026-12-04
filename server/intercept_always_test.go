package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dbtest"
)

// 任务 14：审批第三个决策值「本任务一直放行」的服务端用例。
//
// 夹具照 server/intercept_detail_test.go:16-31 的形状：手搓 &Manager{pg, interceptor}
// 绕过 NewManager，因此钩子必须显式装上（SetAlwaysAllowHook），否则 always 永远只放行、
// 不落范围。

type alwaysFixture struct {
	s     *Server
	d     *db.DB
	m     *Manager
	ic    *intercept.Interceptor
	token string
	h     http.Handler
	task  *db.Task
}

func newAlwaysFixture(t *testing.T) *alwaysFixture {
	t.Helper()
	dsn := dbtest.DSN(t)
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	assertIsolatedPostgres(t, d)

	m := &Manager{pg: d, interceptor: intercept.New(d)}
	m.interceptor.SetAlwaysAllowHook(m.recordAlwaysAllowScope)
	s := &Server{m: m, jwtKey: []byte("always-allow-test-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.PG().CreateTask("always allow fixture", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// intercept_pending.task_id 是裸 TEXT，无外键，按 task_id 显式清；
		// task_scope.task_id 级联于 DeleteTask。
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, strconv.FormatInt(task.ID, 10))
		_ = d.DeleteTask(task.ID)
	})
	return &alwaysFixture{s: s, d: d, m: m, ic: m.interceptor, token: token, h: s.Handler(), task: task}
}

func (f *alwaysFixture) do(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.token)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func (f *alwaysFixture) decide(t *testing.T, id int64, decision string) *httptest.ResponseRecorder {
	t.Helper()
	return f.do(t, http.MethodPost, fmt.Sprintf("/api/intercept/pending/%d/decide", id), fmt.Sprintf(`{"decision":%q}`, decision))
}

// createPending 建一条 pending；ruleName 决定它是不是范围闸门发出的审批。
func (f *alwaysFixture) createPending(t *testing.T, taskID, toolName, input, ruleName string) int64 {
	t.Helper()
	id, err := f.d.CreateInterceptPending(0, 0, taskID, "test", toolName, []byte(input), "[范围] 确认",
		&db.InterceptAudit{InitialAction: "ask", RuleName: ruleName, ExecutionStatus: "not_started"})
	if err != nil {
		t.Fatal(err)
	}
	// 按行号自清：有些用例会造 task_id 为空串、非数字、不存在任务号的审批行，夹具的清理只按
	// 本任务的 task_id 删，删不到它们；留在隔离库里会进全局审批列表，干扰按全局轮询的用例。
	t.Cleanup(func() { _, _ = f.d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
	return id
}

func (f *alwaysFixture) taskIDString() string { return strconv.FormatInt(f.task.ID, 10) }

func (f *alwaysFixture) scopeRows(t *testing.T) []db.TaskScope {
	t.Helper()
	rows, err := f.d.Assets().ListTaskScope(f.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func pendingIDsForTask(t *testing.T, d *db.DB, taskID string) []int64 {
	t.Helper()
	list, err := d.ListPendingIntercepts()
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, p := range list {
		if p.TaskID != nil && *p.TaskID == taskID {
			ids = append(ids, p.ID)
		}
	}
	return ids
}

// waitPendingForTask 轮询直到该任务出现一条 pending，返回其 id（>10s 判失败）。
func waitPendingForTask(t *testing.T, d *db.DB, taskID string) int64 {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if ids := pendingIDsForTask(t, d, taskID); len(ids) > 0 {
			return ids[0]
		}
		if time.Now().After(deadline) {
			t.Fatal("等待 pending 超时（>10s），范围审批未创建")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func decodeAlwaysResp(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
	return m
}

func TestInterceptDecideAlwaysAllow(t *testing.T) {
	f := newAlwaysFixture(t)
	input := `{"command":"curl http://api.corp.internal/"}`
	id := f.createPending(t, f.taskIDString(), "Bash", input, intercept.ScopeAskRuleName)

	rec := f.decide(t, id, "always")
	if rec.Code != 200 {
		t.Fatalf("decide always: %d %s", rec.Code, rec.Body.String())
	}
	m := decodeAlwaysResp(t, rec)
	if m["ok"] != true || m["decision"] != "always" || m["scope_added"] != true {
		t.Fatalf("response = %v, want ok/always/true", m)
	}

	var status, src string
	if err := f.d.QueryRow(`SELECT status, decision_source FROM intercept_pending WHERE id=$1`, id).Scan(&status, &src); err != nil {
		t.Fatal(err)
	}
	if status != "allowed" || src != "manual" {
		t.Fatalf("pending status=%q source=%q, want allowed/manual", status, src)
	}

	var n int
	for _, row := range f.scopeRows(t) {
		if row.Kind == "subdomain" && row.Domain == "api.corp.internal" {
			n++
			if row.Source != "manual" || row.Reason != "审批放行" {
				t.Fatalf("scope row source=%q reason=%q, want manual/审批放行", row.Source, row.Reason)
			}
			if row.Kind == "root_domain" {
				t.Fatal("scope row must be subdomain, not root_domain")
			}
		}
	}
	if n != 1 {
		t.Fatalf("api.corp.internal subdomain rows=%d, want 1", n)
	}
}

func TestDecideAlwaysRequiresTaskID(t *testing.T) {
	f := newAlwaysFixture(t)
	id := f.createPending(t, "", "Bash", `{"command":"curl http://api.corp.internal/"}`, intercept.ScopeAskRuleName)

	if rec := f.decide(t, id, "always"); rec.Code != 400 {
		t.Fatalf("always with empty task_id: %d %s, want 400", rec.Code, rec.Body.String())
	}
	var status string
	if err := f.d.QueryRow(`SELECT status FROM intercept_pending WHERE id=$1`, id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "pending" {
		t.Fatalf("status=%q, want pending", status)
	}
	// 仍可用 allowed 解掉。
	if rec := f.decide(t, id, "allowed"); rec.Code != 200 {
		t.Fatalf("allowed after always-400: %d %s", rec.Code, rec.Body.String())
	}
}

func TestDecideAlwaysRejectsNonNumericTaskID(t *testing.T) {
	f := newAlwaysFixture(t)
	id := f.createPending(t, "approval-http", "Bash", `{"command":"curl http://api.corp.internal/"}`, intercept.ScopeAskRuleName)

	if rec := f.decide(t, id, "always"); rec.Code != 400 {
		t.Fatalf("always with non-numeric task_id: %d %s, want 400", rec.Code, rec.Body.String())
	}
	var status string
	if err := f.d.QueryRow(`SELECT status FROM intercept_pending WHERE id=$1`, id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "pending" {
		t.Fatalf("status=%q, want pending", status)
	}
	if rows := f.scopeRows(t); len(rows) != 0 {
		t.Fatalf("task_scope rows=%d, want 0", len(rows))
	}
}

func TestInterceptDetailHasNoAlwaysFlag(t *testing.T) {
	f := newAlwaysFixture(t)
	emptyID := f.createPending(t, "", "Bash", `{"command":"curl http://api.corp.internal/"}`, intercept.ScopeAskRuleName)
	nonNumID := f.createPending(t, "approval-http", "Bash", `{"command":"curl http://api.corp.internal/"}`, intercept.ScopeAskRuleName)

	check := func(id int64) {
		rec := f.do(t, http.MethodGet, fmt.Sprintf("/api/intercept/history/%d", id), "")
		if rec.Code != 200 {
			t.Fatalf("detail %d: %d %s", id, rec.Code, rec.Body.String())
		}
		body := decodeAlwaysResp(t, rec)
		for k := range body {
			if strings.Contains(strings.ToLower(k), "always") {
				t.Fatalf("top-level key %q implies an always flag", k)
			}
		}
		if audit, ok := body["audit"].(map[string]any); ok {
			for k := range audit {
				if strings.Contains(strings.ToLower(k), "always") {
					t.Fatalf("audit key %q implies an always flag", k)
				}
			}
		}
	}
	check(emptyID)
	check(nonNumID)
}

func TestDecideAlwaysIdempotent(t *testing.T) {
	f := newAlwaysFixture(t)
	id := f.createPending(t, f.taskIDString(), "Bash", `{"command":"curl http://api.corp.internal/"}`, intercept.ScopeAskRuleName)

	if rec := f.decide(t, id, "always"); rec.Code != 200 {
		t.Fatalf("first always: %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.decide(t, id, "always"); rec.Code != 409 {
		t.Fatalf("second always: %d %s, want 409", rec.Code, rec.Body.String())
	}
	if rows := f.scopeRows(t); len(rows) != 1 {
		t.Fatalf("scope rows=%d, want 1", len(rows))
	}
}

func TestAlwaysAllowNotAddedTwice(t *testing.T) {
	f := newAlwaysFixture(t)
	input := `{"command":"curl http://api.corp.internal/"}`
	id1 := f.createPending(t, f.taskIDString(), "Bash", input, intercept.ScopeAskRuleName)
	id2 := f.createPending(t, f.taskIDString(), "Bash", input, intercept.ScopeAskRuleName)

	if rec := f.decide(t, id1, "always"); rec.Code != 200 {
		t.Fatalf("first always: %d %s", rec.Code, rec.Body.String())
	} else if m := decodeAlwaysResp(t, rec); m["scope_added"] != true {
		t.Fatalf("first scope_added=%v, want true", m["scope_added"])
	}
	rec := f.decide(t, id2, "always")
	if rec.Code != 200 {
		t.Fatalf("second always: %d %s", rec.Code, rec.Body.String())
	}
	if m := decodeAlwaysResp(t, rec); m["scope_added"] != false {
		t.Fatalf("second scope_added=%v, want false", m["scope_added"])
	}
	if rows := f.scopeRows(t); len(rows) != 1 {
		t.Fatalf("scope rows=%d, want 1", len(rows))
	}
}

func TestAlwaysAllowPromotesPendingScope(t *testing.T) {
	f := newAlwaysFixture(t)
	if _, err := f.d.Exec(`INSERT INTO task_scope(task_id, kind, domain, source)
VALUES ($1,'subdomain','api.corp.internal','pending')`, f.task.ID); err != nil {
		t.Fatalf("insert pending scope: %v", err)
	}
	id := f.createPending(t, f.taskIDString(), "Bash", `{"command":"curl http://api.corp.internal/"}`, intercept.ScopeAskRuleName)

	rec := f.decide(t, id, "always")
	if rec.Code != 200 {
		t.Fatalf("always: %d %s", rec.Code, rec.Body.String())
	}
	if m := decodeAlwaysResp(t, rec); m["scope_added"] != true {
		t.Fatalf("scope_added=%v, want true (promotion)", m["scope_added"])
	}
	rows := f.scopeRows(t)
	var promoted int
	for _, row := range rows {
		if row.Kind == "subdomain" && row.Domain == "api.corp.internal" {
			promoted++
			if row.Source != "manual" {
				t.Fatalf("promoted row source=%q, want manual", row.Source)
			}
		}
	}
	if promoted != 1 {
		t.Fatalf("api.corp.internal rows=%d, want 1", promoted)
	}
	matcher := intercept.NewScopeMatcher(intercept.ScopeRowsFromTaskScope(rows), nil)
	if v := matcher.Check("api.corp.internal"); v != intercept.ScopeIn {
		t.Fatalf("matcher.Check(api.corp.internal)=%v, want ScopeIn", v)
	}
}

func TestAlwaysAllowNoScopeCandidate(t *testing.T) {
	f := newAlwaysFixture(t)
	id := f.createPending(t, f.taskIDString(), "Bash", `{}`, intercept.ScopeAskRuleName)

	rec := f.decide(t, id, "always")
	if rec.Code != 200 {
		t.Fatalf("always: %d %s", rec.Code, rec.Body.String())
	}
	if m := decodeAlwaysResp(t, rec); m["scope_added"] != false {
		t.Fatalf("scope_added=%v, want false", m["scope_added"])
	}
	if rows := f.scopeRows(t); len(rows) != 0 {
		t.Fatalf("scope rows=%d, want 0 (no keyword fallback)", len(rows))
	}
}

func TestAlwaysAllowNonScopeAskAddsNoScope(t *testing.T) {
	f := newAlwaysFixture(t)
	id := f.createPending(t, f.taskIDString(), "Bash", `{"command":"curl http://api.corp.internal/"}`, "拦截规则 X")

	rec := f.decide(t, id, "always")
	if rec.Code != 200 {
		t.Fatalf("always: %d %s", rec.Code, rec.Body.String())
	}
	m := decodeAlwaysResp(t, rec)
	if len(m) != 3 || m["ok"] != true || m["decision"] != "always" || m["scope_added"] != false {
		t.Fatalf("response keys/values = %v, want exactly {ok:true,decision:always,scope_added:false}", m)
	}
	if rows := f.scopeRows(t); len(rows) != 0 {
		t.Fatalf("scope rows=%d, want 0", len(rows))
	}
}

func TestAlwaysAllowSurvivesHookFailure(t *testing.T) {
	f := newAlwaysFixture(t)
	id := f.createPending(t, "999999999", "Bash", `{"command":"curl http://api.corp.internal/"}`, intercept.ScopeAskRuleName)

	rec := f.decide(t, id, "always")
	if rec.Code != 200 {
		t.Fatalf("always: %d %s, want 200 (approval already persisted)", rec.Code, rec.Body.String())
	}
	m := decodeAlwaysResp(t, rec)
	if m["ok"] != true || m["scope_added"] != false {
		t.Fatalf("response = %v, want ok:true scope_added:false", m)
	}
	if note, _ := m["scope_note"].(string); note == "" {
		t.Fatalf("scope_note empty, want non-empty on hook failure: %v", m)
	}
	var status string
	if err := f.d.QueryRow(`SELECT status FROM intercept_pending WHERE id=$1`, id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "allowed" {
		t.Fatalf("status=%q, want allowed", status)
	}
}

func TestAlwaysAllowUnblocksHandleAsk(t *testing.T) {
	f := newAlwaysFixture(t)
	ctx := intercept.WithTaskContext(context.Background(), f.taskIDString(), "test", nil)
	dec := intercept.Decision{
		Action: "ask", RuleName: intercept.ScopeAskRuleName, Message: "范围外",
		TimeoutEnabled: true, TimeoutSeconds: 5, TimeoutAction: "deny",
	}
	done := make(chan bool, 1)
	start := time.Now()
	go func() {
		done <- f.ic.HandleAsk(ctx, 0, dec, "Bash", []byte(`{"command":"curl http://api.corp.internal/"}`))
	}()

	pendingID := waitPendingForTask(t, f.d, f.taskIDString())
	if rec := f.decide(t, pendingID, "always"); rec.Code != 200 {
		t.Fatalf("always: %d %s", rec.Code, rec.Body.String())
	}
	select {
	case allowed := <-done:
		if !allowed {
			t.Fatal("HandleAsk 返回 false，want true")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("未被 always 放行，耗时超过 10s")
	}
	if elapsed := time.Since(start); elapsed >= 3*time.Second {
		t.Fatalf("HandleAsk 耗时 %v >= 3s：i.pending.resolve 可能缺失（只在超时那一刻才返回）", elapsed)
	}
}

func TestAlwaysAllowUnblocksNextScopeCheck(t *testing.T) {
	f := newAlwaysFixture(t)
	as := f.m.PG().Assets()
	// (a) 先落一条判不了 api.corp.internal 的可判主机行，使 Check 落到 Out（而非 Unknown 放行）。
	if _, err := as.AddAgentScope(f.task.ID, "subdomain", "only-scope.example", "fixture", "agent"); err != nil {
		t.Fatal(err)
	}
	// (b)(d) 真实范围源 + 字面 ScopePolicy，不查档位快照。
	g := guard.NewWithScope(f.ic, assetScopeSource{as}, func(context.Context) (*guard.ScopePolicy, error) {
		return &guard.ScopePolicy{OutOfScopeAction: "ask", LoadFailureAction: "deny"}, nil
	}, nil)
	// (e) 四参 WithTaskContext + WithConvID。
	ctx := intercept.WithTaskContext(context.Background(), f.taskIDString(), "test", nil)
	ctx = intercept.WithConvID(ctx, 0)
	// (c) 白名单外工具名，只剩范围闸门 + 空资产闸门，结果确定。
	tool := "mcp__probe__fetch"
	input := []byte(`{"command":"curl http://api.corp.internal/"}`)

	type result struct {
		blocked bool
		msg     string
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		blocked, msg, _ := g.Hooks().PreToolUse(ctx, tool, input)
		done <- result{blocked, msg}
	}()

	pendingID := waitPendingForTask(t, f.d, f.taskIDString())
	if rec := f.decide(t, pendingID, "always"); rec.Code != 200 {
		t.Fatalf("always: %d %s", rec.Code, rec.Body.String())
	}
	select {
	case r := <-done:
		if r.blocked {
			t.Fatalf("first PreToolUse still blocked after always: %s", r.msg)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("未被 always 放行，耗时超过 10s")
	}
	if elapsed := time.Since(start); elapsed >= 3*time.Second {
		t.Fatalf("first PreToolUse 耗时 %v >= 3s", elapsed)
	}

	// 第二次同一输入：同步调用，应放行且不新增 pending（已不再是 Out）。
	blocked, msg, _ := g.Hooks().PreToolUse(ctx, tool, input)
	if blocked {
		t.Fatalf("second PreToolUse blocked: %s", msg)
	}
	if ids := pendingIDsForTask(t, f.d, f.taskIDString()); len(ids) != 0 {
		t.Fatalf("second PreToolUse created a new pending: %v（仍未判为范围内）", ids)
	}
}

// askViaGate 用真实范围闸门发一次 PreToolUse，使 pending 的文案与 audit 记录都来自
// 闸门本身（而不是测试手搓 CreateInterceptPending）——安全复核问题 1 的前提正是
// 「闸门只点名了一个目标」。返回该次调用的结果通道。
func askViaGate(t *testing.T, f *alwaysFixture, as *db.AssetStore, tool string, input []byte, ctx context.Context) chan bool {
	t.Helper()
	g := guard.NewWithScope(f.ic, assetScopeSource{as}, func(context.Context) (*guard.ScopePolicy, error) {
		return &guard.ScopePolicy{OutOfScopeAction: "ask", LoadFailureAction: "deny"}, nil
	}, nil)
	done := make(chan bool, 1)
	go func() {
		blocked, _, _ := g.Hooks().PreToolUse(ctx, tool, input)
		done <- blocked
	}()
	return done
}

// TestAlwaysAllowOnlyRecordsPromptedTarget 钉住安全复核问题 1（「全部候选」面）：
// 一次「本任务一直放行」只能落成闸门**点名的那一个目标**的范围条目；同一条命令里
// 被提取到的其它候选（这段复现里是 nmap 的超宽网段 0.0.0.0/0 与另一个主机
// evil.example.net）不得因为这次点击变成范围内。
//
// 为什么必须是端到端：闸门在 guard/scope.go 先判 Hosts、命中第一个 Out 就 break，
// 后续候选（含 Networks）根本没判过；只有走过真实的闸门→审批→always→再判定，
// 才能证明写入侧不是按「提取到的全部候选」落库。
func TestAlwaysAllowOnlyRecordsPromptedTarget(t *testing.T) {
	f := newAlwaysFixture(t)
	as := f.m.PG().Assets()
	// 一条判不了目标的可判主机行，使第一个主机候选判 Out（而非 Unknown 放行）。
	if _, err := as.AddAgentScope(f.task.ID, "subdomain", "only-scope.example", "fixture", "agent"); err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithTaskContext(context.Background(), f.taskIDString(), "test", nil)
	ctx = intercept.WithConvID(ctx, 0)
	tool := "mcp__probe__fetch"
	// 第一个主机 api.corp.internal 判 Out → 闸门点名它；后两个候选（evil.example.net、
	// 0.0.0.0/0）在闸门里没被判定过，但都在同一条输入的提取结果里。
	input := []byte(`{"command":"curl -s http://api.corp.internal/ http://evil.example.net/ && nmap -sS 0.0.0.0/0"}`)

	done := askViaGate(t, f, as, tool, input, ctx)
	pendingID := waitPendingForTask(t, f.d, f.taskIDString())
	if rec := f.decide(t, pendingID, "always"); rec.Code != 200 {
		t.Fatalf("always: %d %s", rec.Code, rec.Body.String())
	} else if m := decodeAlwaysResp(t, rec); m["scope_added"] != true {
		t.Fatalf("scope_added=%v, want true", m["scope_added"])
	}
	select {
	case blocked := <-done:
		if blocked {
			t.Fatal("被 always 放行后首次调用仍 blocked")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("未被 always 放行，耗时超过 10s")
	}

	rows, err := as.ListTaskScope(f.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	// 只应新增一条 manual 行：被点名的 api.corp.internal（subdomain，精确）。
	for _, r := range rows {
		if r.Source != "manual" {
			continue
		}
		if r.Kind != "subdomain" || r.Domain != "api.corp.internal" {
			t.Fatalf("审批落成了未点名的范围条目：kind=%s domain=%q net=%q value=%q（只应落 api.corp.internal）",
				r.Kind, r.Domain, r.Net, r.Value)
		}
	}
	m := intercept.NewScopeMatcher(intercept.ScopeRowsFromTaskScope(rows), nil)
	if v := m.Check("api.corp.internal"); v != intercept.ScopeIn {
		t.Fatalf("被点名目标 Check(api.corp.internal)=%v, want ScopeIn", v)
	}
	// 未点名的候选必须仍在范围外：超宽网段、另一个主机、以及网段里的地址。
	if v := m.CheckNetwork("203.0.113.0/24"); v != intercept.ScopeOut {
		t.Fatalf("CheckNetwork(203.0.113.0/24)=%v, want ScopeOut（0.0.0.0/0 不得因这次点击入范围）", v)
	}
	for _, host := range []string{"203.0.113.9", "169.254.169.254", "evil.example.net"} {
		if v := m.Check(host); v != intercept.ScopeOut {
			t.Fatalf("Check(%s)=%v, want ScopeOut（未被点名的候选不得入范围）", host, v)
		}
	}
}

// TestAlwaysAllowDoesNotPromoteAgentPendingScope 钉住安全复核问题 1（「转正 agent 扩充行」面）：
// 目标任务里有一条由 agent 自己 add_task_scope 写下的 source='pending' 扩充行（如整段
// 10.0.0.0/8），对一条只点名 api.corp.internal 的审批点 always，不得把那条 pending 行
// 按「同键」转正成 manual——否则一次以单个主机为由的点击，就把 agent 自己提交的待授权
// 扩充变成了范围内。
func TestAlwaysAllowDoesNotPromoteAgentPendingScope(t *testing.T) {
	f := newAlwaysFixture(t)
	as := f.m.PG().Assets()
	if _, err := as.AddAgentScope(f.task.ID, "subdomain", "only-scope.example", "fixture", "agent"); err != nil {
		t.Fatal(err)
	}
	// agent 自己扩充的待授权网段：source='pending'，不进判定集（ScopeRowsFromTaskScope 丢弃）。
	if _, err := f.d.Exec(`INSERT INTO task_scope(task_id, kind, net, source)
VALUES ($1,'cidr','10.0.0.0/8','pending')`, f.task.ID); err != nil {
		t.Fatalf("insert pending cidr: %v", err)
	}
	ctx := intercept.WithTaskContext(context.Background(), f.taskIDString(), "test", nil)
	ctx = intercept.WithConvID(ctx, 0)
	// 命令里带上了那个待授权网段，但闸门先判 Hosts、命中 api.corp.internal 就 break，
	// 所以审批文案只点名了 api.corp.internal——10.0.0.0/8 并未被这次审批确认过。
	input := []byte(`{"command":"curl -s http://api.corp.internal/ && nmap 10.0.0.0/8"}`)

	done := askViaGate(t, f, as, "mcp__probe__fetch", input, ctx)
	pendingID := waitPendingForTask(t, f.d, f.taskIDString())
	if rec := f.decide(t, pendingID, "always"); rec.Code != 200 {
		t.Fatalf("always: %d %s", rec.Code, rec.Body.String())
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("未被 always 放行，耗时超过 10s")
	}

	var pendingSource string
	if err := f.d.QueryRow(`SELECT source FROM task_scope WHERE task_id=$1 AND kind='cidr' AND COALESCE(net::text,'')='10.0.0.0/8'`, f.task.ID).Scan(&pendingSource); err != nil {
		t.Fatalf("select pending cidr: %v", err)
	}
	if pendingSource != "pending" {
		t.Fatalf("agent 的待授权网段被转正成 %q，want 仍为 pending（未被本次审批点名）", pendingSource)
	}
	rows, err := as.ListTaskScope(f.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	m := intercept.NewScopeMatcher(intercept.ScopeRowsFromTaskScope(rows), nil)
	if v := m.Check("api.corp.internal"); v != intercept.ScopeIn {
		t.Fatalf("被点名目标 Check(api.corp.internal)=%v, want ScopeIn", v)
	}
	if v := m.Check("10.9.9.9"); v != intercept.ScopeOut {
		t.Fatalf("Check(10.9.9.9)=%v, want ScopeOut（agent 的 pending 扩充不得因这次点击入范围）", v)
	}
}

// TestAlwaysAllowUnboundedCIDRNotWritten 钉住安全复核问题 2 的端到端面：即使闸门这次
// 点名的就是一个 /0 网段（命令里只有 nmap 0.0.0.0/0），"本任务一直放行"也不得把它落成
// manual 行——一次点击解除整个地址空间的边界。审批本身仍生效（200/ok:true），只是范围
// 写入被拒，体现在 scope_added:false + scope_note。
func TestAlwaysAllowUnboundedCIDRNotWritten(t *testing.T) {
	f := newAlwaysFixture(t)
	as := f.m.PG().Assets()
	// 一条可判主机行，使 0.0.0.0/0 在 CheckNetwork 里有边界 → 判 Out（进审批）。
	if _, err := as.AddAgentScope(f.task.ID, "subdomain", "only-scope.example", "fixture", "agent"); err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithTaskContext(context.Background(), f.taskIDString(), "test", nil)
	ctx = intercept.WithConvID(ctx, 0)
	input := []byte(`{"command":"nmap -sS 0.0.0.0/0"}`)

	done := askViaGate(t, f, as, "mcp__probe__fetch", input, ctx)
	pendingID := waitPendingForTask(t, f.d, f.taskIDString())
	rec := f.decide(t, pendingID, "always")
	if rec.Code != 200 {
		t.Fatalf("always: %d %s, want 200（审批已生效）", rec.Code, rec.Body.String())
	}
	m := decodeAlwaysResp(t, rec)
	if m["ok"] != true || m["scope_added"] != false {
		t.Fatalf("response = %v, want ok:true scope_added:false（/0 不得落范围）", m)
	}
	if note, _ := m["scope_note"].(string); note == "" {
		t.Fatalf("scope_note empty, want non-empty（范围写入被拒可观测）: %v", m)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("未被 always 放行，耗时超过 10s")
	}
	// 任一地址仍必须判范围外：/0 没有落库。
	rows, err := as.ListTaskScope(f.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	matcher := intercept.NewScopeMatcher(intercept.ScopeRowsFromTaskScope(rows), nil)
	for _, host := range []string{"203.0.113.9", "169.254.169.254", "10.9.9.9"} {
		if v := matcher.Check(host); v != intercept.ScopeOut {
			t.Fatalf("Check(%s)=%v, want ScopeOut（0.0.0.0/0 不得因这次点击入范围）", host, v)
		}
	}
	if v := matcher.CheckNetwork("203.0.113.0/24"); v != intercept.ScopeOut {
		t.Fatalf("CheckNetwork(203.0.113.0/24)=%v, want ScopeOut", v)
	}
}
