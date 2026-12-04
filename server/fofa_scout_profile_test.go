package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/taskprofile"
	actool "github.com/Autumn-27/norma/tool"
)

// 本文件钉住评审 #35 与任务 15 收尾（裁定 3）的两条约束：
//  - 建任务接口接受 redteam 档（任务 12/13/15 落地后放开红队建档：201、落库落快照）；
//  - 红队档禁掉 fofa-src 技能与 fofa MCP 时，整条 fofa_scout 专职通道（slot 与提示词路由段）
//    一并跳过；通用档、src 档与未挂档位的老任务产物不变。

func timeNowNano() int64 { return time.Now().UnixNano() }

func mustProfileDef(t *testing.T, key string) *taskprofile.Definition {
	t.Helper()
	def, err := taskprofile.Load(key)
	if err != nil {
		t.Fatalf("装载档位 %s: %v", key, err)
	}
	return def
}

// TestCreateTaskAcceptsRedteamProfileHTTP 裁定 3（任务 12/13/15 落地后放开）：建任务接口接受
// redteam 档，回 201、落库落快照、mode 镜像为 standard、内存句柄档位为 redteam。
func TestCreateTaskAcceptsRedteamProfileHTTP(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	name := "redteam-create-" + strconv.FormatInt(timeNowNano(), 10)
	description := "红队档创建-" + name
	body := profileCreateBody(description, "第二段应放行", "redteam", "", "", name)

	rec := postProfileTask(t, h, token, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/tasks profile=redteam = %d，want 201：%s", rec.Code, rec.Body.String())
	}
	id := taskIDFromBody(t, rec.Body.Bytes())
	t.Cleanup(func() { cleanupProfileTask(t, d, id, name) })

	var (
		profile string
		mode    string
		snap    string
	)
	if err := d.QueryRow(`SELECT COALESCE(profile,''), COALESCE(mode,''), COALESCE(profile_snapshot,'{}'::jsonb)::text
FROM tasks WHERE id=$1`, id).Scan(&profile, &mode, &snap); err != nil {
		t.Fatalf("回读任务行: %v", err)
	}
	if profile != "redteam" {
		t.Fatalf("库里 profile = %q，want redteam", profile)
	}
	if mode != "standard" {
		t.Fatalf("库里 mode = %q，want standard（redteam 不是 src）", mode)
	}
	snapshot, err := db.UnmarshalProfileSnapshot([]byte(snap))
	if err != nil {
		t.Fatalf("快照不可解: %v", err)
	}
	if snapshot.Key != "redteam" {
		t.Fatalf("快照 Key = %q，want redteam", snapshot.Key)
	}
	task, ok := s.m.Task(strconv.FormatInt(id, 10))
	if !ok {
		t.Fatalf("建出的任务 %d 不在内存里", id)
	}
	if got := task.profileView().Profile; got != "redteam" {
		t.Fatalf("内存句柄档位 = %q，want redteam", got)
	}
}

// TestCreateTaskAcceptsGeneralAndSrcHTTP 同一入口对 general/src 照旧放行（拦截只针对 redteam）。
func TestCreateTaskAcceptsGeneralAndSrcHTTP(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	for _, key := range []string{"general", "src"} {
		name := "keep-" + key + "-" + strconv.FormatInt(timeNowNano(), 10)
		body := profileCreateBody("非红队档创建 "+key, "应当成功", key, "", "", name)
		rec := postProfileTask(t, h, token, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /api/tasks profile=%s = %d，want 201：%s", key, rec.Code, rec.Body.String())
		}
		id := taskIDFromBody(t, rec.Body.Bytes())
		t.Cleanup(func() { cleanupProfileTask(t, d, id, name) })
		task, ok := s.m.Task(strconv.FormatInt(id, 10))
		if !ok {
			t.Fatalf("建出的任务 %d 不在内存里", id)
		}
		if got := task.profileView().Profile; got != key {
			t.Fatalf("内存任务档位 = %q，want %q", got, key)
		}
	}
}

// TestCreateTaskKeepsRedteamInCatalog 目录接口仍下发 redteam（列表、校验、迁移还要用），
// 拦截只落在创建这一个入口。
func TestCreateTaskKeepsRedteamInCatalog(t *testing.T) {
	_, _, h, token := profileAPITestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/task-profiles", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/task-profiles = %d：%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"key":"redteam"`) {
		t.Fatalf("目录里丢了 redteam：%s", rec.Body.String())
	}
	if key, _, err := db.NormalizeTaskProfile("redteam", "", ""); err != nil || key != "redteam" {
		t.Fatalf("NormalizeTaskProfile 应当照旧接受 redteam：key=%q err=%v", key, err)
	}
}

// TestFofaScoutSlotGatedByTaskProfile（评审 #35）：档位 Runtime 里禁掉 fofa-src 技能或 fofa
// MCP 时，本轮 slot 列表里没有 fofa_scout；通用档、src 档与未挂档位的老任务照旧装配。
func TestFofaScoutSlotGatedByTaskProfile(t *testing.T) {
	m := profileContextTestManager(t)
	// 前置：专职 agent 行必须启用，否则「没有 slot」测不出档位的作用。
	if _, err := m.pg.Exec(`UPDATE agents SET enabled=true WHERE key=$1`, FofaScoutAgentKey); err != nil {
		t.Fatalf("启用 fofa_scout: %v", err)
	}
	e := NewEngine(m)
	task := &Task{ID: "999999999", WorkerCount: 2}
	base := legacySlots(t, task)

	cases := []struct {
		key      string
		wantSlot bool
	}{
		{"general", true},
		{"src", true},
		{"redteam", false},
	}
	for _, tc := range cases {
		rt := taskprofile.RuntimeFromDefinition(mustProfileDef(t, tc.key))
		if got := fofaScoutChannelEnabled(rt); got != tc.wantSlot {
			t.Fatalf("档位 %s 的 FOFA 通道判定 = %v，want %v", tc.key, got, tc.wantSlot)
		}
		slots := e.appendFofaScoutSlot(rt, append([]WorkerSlot(nil), base...))
		if hasFofaScoutSlot(slots) != tc.wantSlot {
			t.Fatalf("档位 %s 的 slot 列表里 fofa_scout 存在=%v，want %v（slots=%+v）",
				tc.key, hasFofaScoutSlot(slots), tc.wantSlot, slots)
		}
		// 普通 worker slot 不受影响：WorkerCount=2 恒有 work#1、work#2。
		if workers := countPlainSlots(slots); workers != 2 {
			t.Fatalf("档位 %s 下普通 worker slot 数 = %d，want 2", tc.key, workers)
		}
	}

	// 未挂档位的老任务（库里 profile 列为空、Runtime 为 nil）：保持改造前的行为，照旧装配。
	if !hasFofaScoutSlot(e.appendFofaScoutSlot(nil, append([]WorkerSlot(nil), base...))) {
		t.Fatal("未挂档位的老任务丢了 fofa_scout slot")
	}
}

func legacySlots(t *testing.T, task *Task) []WorkerSlot {
	t.Helper()
	slots, err := ExpandWorkerSlots(nil, workerCountForTask(task, 2))
	if err != nil {
		t.Fatalf("展开 worker slot: %v", err)
	}
	return slots
}

func hasFofaScoutSlot(slots []WorkerSlot) bool {
	for _, slot := range slots {
		if slot.AgentKey == FofaScoutAgentKey || slot.Name == FofaScoutSlotName {
			return true
		}
	}
	return false
}

func countPlainSlots(slots []WorkerSlot) int {
	n := 0
	for _, slot := range slots {
		if slot.AgentKey == "" {
			n++
		}
	}
	return n
}

// TestFofaScoutSlotSkippedWhenDisabled 原有开关照旧优先：agent 行停用时任何档位都不装配。
func TestFofaScoutSlotSkippedWhenDisabled(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := &Task{ID: "999999998", WorkerCount: 1}
	base := legacySlots(t, task)
	if _, err := m.pg.Exec(`UPDATE agents SET enabled=false WHERE key=$1`, FofaScoutAgentKey); err != nil {
		t.Fatalf("停用 fofa_scout: %v", err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`UPDATE agents SET enabled=true WHERE key=$1`, FofaScoutAgentKey) })
	rt := taskprofile.RuntimeFromDefinition(mustProfileDef(t, "general"))
	if hasFofaScoutSlot(e.appendFofaScoutSlot(rt, base)) {
		t.Fatal("agent 行停用时仍装配了 fofa_scout slot")
	}
	// 档位通道未禁用 + agent 行启用 → 装配（上面的 Cleanup 之前先恢复到启用态验证）。
	if _, err := m.pg.Exec(`UPDATE agents SET enabled=true WHERE key=$1`, FofaScoutAgentKey); err != nil {
		t.Fatalf("重新启用 fofa_scout: %v", err)
	}
	if !hasFofaScoutSlot(e.appendFofaScoutSlot(rt, base)) {
		t.Fatal("agent 行启用且档位未禁用时没装配 fofa_scout slot")
	}
}

// TestProfileVariantBodyStripsFofaRouting（评审 #35 的提示词一半）：红队档的 planner/worker
// 变体正文剔除 FOFA 路由段（v1 路由段与 v2 传参纠偏段），用户正文原样保留；general/src 与
// 未知变体不产生变体（沿用 DB 正文，逐字节不变）。
func TestProfileVariantBodyStripsFofaRouting(t *testing.T) {
	const userText = "【人写的补充】按这个打法走"
	plannerBody := "planner 正文开篇\n\n" + fofaScoutPlannerExtra + "\n\n" + fofaScoutPlannerParamFix + "\n\n" + userText + "\n"

	for _, agentKey := range []string{"planner", "worker"} {
		got, ok := profileVariantBody(agentKey, "redteam", plannerBody)
		if !ok {
			t.Fatalf("%s 的红队档应当产生变体正文", agentKey)
		}
		if strings.Contains(got, fofaScoutPromptMarker) || strings.Contains(got, "fofa-scout-routing-v2") {
			t.Fatalf("%s 的红队档正文仍带 FOFA 路由段：%s", agentKey, got)
		}
		if strings.Contains(got, "fofa_scout") {
			t.Fatalf("%s 的红队档正文仍提 fofa_scout：%s", agentKey, got)
		}
		if !strings.Contains(got, userText) || !strings.Contains(got, "planner 正文开篇") {
			t.Fatalf("%s 剔除 FOFA 段时误删了正文：%s", agentKey, got)
		}
	}

	workerBody := "worker 正文开篇\n\n" + fofaScoutWorkerExtra + "\n\n" + userText + "\n"
	wgot, wok := profileVariantBody("worker", "redteam", workerBody)
	if !wok || strings.Contains(wgot, "get_alerts") || !strings.Contains(wgot, userText) {
		t.Fatalf("红队档 worker 变体正文不对：ok=%v body=%s", wok, wgot)
	}

	for _, variant := range []string{"", "src", "general", "nope"} {
		if _, ok := profileVariantBody("planner", variant, plannerBody); ok {
			t.Fatalf("变体 %q 不该产生变体正文（该档 FOFA 通道照旧可用）", variant)
		}
	}
	// 正文里本来就没有 FOFA 段时不做无谓改写：返回 not found，沿用 DB 正文。
	if _, ok := profileVariantBody("planner", "redteam", "干净的 planner 正文"); ok {
		t.Fatal("没有 FOFA 段时不该产生变体正文")
	}
}

// TestProfilePromptOverrideResolvesVariant 线上接线：PromptOverride("<agent>.<variant>") 在
// 基础模板里含 FOFA 段时返回剔除后的变体正文；不含时回落到基础模板（return false，交给
// renderSystemWith 走原路径）。这钉住「红队档 planner 提示里没有 FOFA 路由那句」。
func TestProfilePromptOverrideResolvesVariant(t *testing.T) {
	base := map[string]string{
		"planner": "planner 正文\n\n" + fofaScoutPlannerExtra + "\n",
		"worker":  "worker 正文\n\n" + fofaScoutWorkerExtra + "\n",
		"goals":   "goals 正文（没有 FOFA 段）\n",
	}
	lookup := func(key string) (string, bool) {
		v, ok := base[key]
		return v, ok
	}
	got, ok := profilePromptOverride(lookup, "planner.redteam")
	if !ok || strings.Contains(got, fofaScoutPromptMarker) || !strings.Contains(got, "planner 正文") {
		t.Fatalf("planner.redteam = %q ok=%v", got, ok)
	}
	got, ok = profilePromptOverride(lookup, "worker.redteam")
	if !ok || strings.Contains(got, fofaScoutPromptMarker) {
		t.Fatalf("worker.redteam = %q ok=%v", got, ok)
	}
	if _, ok := profilePromptOverride(lookup, "goals.redteam"); ok {
		t.Fatal("没有 FOFA 段的 agent 不该产生变体正文")
	}
	if _, ok := profilePromptOverride(lookup, "planner.src"); ok {
		t.Fatal("src 档不该产生变体正文")
	}
	if _, ok := profilePromptOverride(lookup, "planner"); ok {
		t.Fatal("不含变体后缀的 key 不该走变体路径")
	}
	// 基础模板不存在时不产生变体（渲染层会退回代码默认正文）。
	if _, ok := profilePromptOverride(func(string) (string, bool) { return "", false }, "planner.redteam"); ok {
		t.Fatal("基础模板缺失时不该产生变体正文")
	}
}

// TestStripFofaRoutingTools 档位禁用 FOFA 通道时，add_intent 上的 agent 路由参数与相关说明要
// 一起消失：工具 schema 同样是进 planner 的正文，留着「必须带 agent=fofa_scout」而 slot 根本
// 没装配，等于指示 planner 把意图写成没人认领的死信。
func TestStripFofaRoutingTools(t *testing.T) {
	rt := taskprofile.RuntimeFromDefinition(mustProfileDef(t, "redteam"))
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"summary": map[string]any{"type": "string", "description": "一句话描述"},
			"agent":   map[string]any{"type": "string", "description": "FOFA 资产收集类意图必须传 fofa_scout。"},
			"intents": map[string]any{
				"type":        "array",
				"description": "要新增的探索方向数组（FOFA 元素务必带 agent）。",
				"items": map[string]any{"type": "object", "properties": map[string]any{
					"summary": map[string]any{"type": "string"},
					"agent":   map[string]any{"type": "string"},
				}},
			},
			"priority": map[string]any{"type": "integer"},
		},
	}
	tool := actool.Build(actool.Spec{
		Name:        "add_intent",
		Description: "生成探索方向。\n★路由：FOFA 资产收集类意图**必须**带 agent=\"fofa_scout\"。其余意图一律不传。",
		Schema:      schema,
	})

	out := stripFofaRoutingTools(rt, []actool.CoreTool{tool})
	if len(out) != 1 {
		t.Fatalf("工具数被改动：%d", len(out))
	}
	if got := out[0].Description(); strings.Contains(strings.ToLower(got), "fofa") {
		t.Fatalf("描述里仍提 FOFA：%s", got)
	}
	if !strings.Contains(out[0].Description(), "生成探索方向") || !strings.Contains(out[0].Description(), "其余意图一律不传") {
		t.Fatalf("剔除 FOFA 句时误删了其余描述：%s", out[0].Description())
	}
	got := out[0].InputSchema()
	props, _ := got["properties"].(map[string]any)
	if _, ok := props["agent"]; ok {
		t.Fatal("顶层 agent 参数还在")
	}
	if _, ok := props["summary"]; !ok {
		t.Fatal("summary 参数被误删")
	}
	if _, ok := props["priority"]; !ok {
		t.Fatal("priority 参数被误删")
	}
	intents, _ := props["intents"].(map[string]any)
	if d, _ := intents["description"].(string); strings.Contains(strings.ToLower(d), "fofa") {
		t.Fatalf("intents 说明仍提 FOFA：%s", d)
	}
	items, _ := intents["items"].(map[string]any)
	iprops, _ := items["properties"].(map[string]any)
	if _, ok := iprops["agent"]; ok {
		t.Fatal("intents 元素上的 agent 字段还在")
	}
	if _, ok := iprops["summary"]; !ok {
		t.Fatal("intents 元素的 summary 被误删")
	}
	// 入参 schema 不被就地改动（同一份 map 可能被多个任务共享）。
	if origProps, ok := schema["properties"].(map[string]any); !ok {
		t.Fatal("前置不成立")
	} else if _, ok := origProps["agent"]; !ok {
		t.Fatal("入参 schema 被就地改动了")
	}

	// 未挂档位 / 通用档 / src 档：原样返回同一个 slice（逐字节等价）。
	for _, tc := range []*taskprofile.Runtime{
		nil,
		{Key: ""},
		taskprofile.RuntimeFromDefinition(mustProfileDef(t, "general")),
		taskprofile.RuntimeFromDefinition(mustProfileDef(t, "src")),
	} {
		in := []actool.CoreTool{tool}
		gotOut := stripFofaRoutingTools(tc, in)
		if len(gotOut) != 1 || gotOut[0] != tool {
			t.Fatalf("档位 %+v 下工具被改动（应当原样返回）", tc)
		}
	}
}

// TestResolveToolsProfileStripsFofaRouting 端到端（相对断言）：走真实的 ToolResolve（含 DB
// 描述/参数覆盖）之后，红队档里 planner 看到的 add_intent 比通用档少掉 FOFA 路由那一部分；
// 通用档的产物与未挂档位逐字段一致（空操作）。
//
// 不假设 DB 里那一行的描述一定含路由段：数据库是 first-insert-only 的历史种子，描述可能是
// 旧版。收窄只需要保证「红队档不比通用档多任何 FOFA 提示」，无论来源是代码默认还是 DB 覆盖。
func TestResolveToolsProfileStripsFofaRouting(t *testing.T) {
	pg, _, _ := profileTestFixture(t, map[string]string{})
	wireTools(pg, nil)
	t.Cleanup(func() { agent.ToolResolve = nil })

	ts := agent.NewToolSet(nil, "planner")
	base := ts.PlannerTools()

	// 把 DB 里 add_intent 那一行强制写成代码默认（含 FOFA 路由段）：seeded 行是 first-insert
	// only 的历史描述，可能早于本段文案，不强制就测不到「剔除」那一步。用完原样写回。
	origRow, err := pg.GetTool("add_intent")
	if err != nil || origRow == nil {
		t.Fatalf("读取 add_intent 工具行: %v", err)
	}
	codeDefault := findToolByName(ts.PlannerTools(), "add_intent")
	if codeDefault == nil {
		t.Fatal("前置不成立：planner 工具集里没有 add_intent")
	}
	if err := pg.UpdateTool("add_intent", codeDefault.Description(), mustJSON(codeDefault.InputSchema()), mustJSON(origRow.Agents), true); err != nil {
		t.Fatalf("覆盖 add_intent 工具行: %v", err)
	}
	t.Cleanup(func() {
		_ = pg.UpdateTool(origRow.Key, origRow.Description, origRow.Schema, mustJSON(origRow.Agents), origRow.Enabled)
	})

	schemaOf := func(tool actool.CoreTool) map[string]any { return tool.InputSchema() }

	resolve := func(ctx context.Context) actool.CoreTool {
		t.Helper()
		resolved, _ := agent.ResolveTools(ctx, "planner", base)
		tool := findToolByName(resolved, "add_intent")
		if tool == nil {
			t.Fatal("resolve 之后 add_intent 不见了")
		}
		return tool
	}

	unset := resolve(context.Background())
	// 非平凡性护栏：没挂档位时这段说明里确实有 FOFA 路由，否则「剔除」断言毫无意义。
	if !mentionsFofa(unset.Description()) {
		t.Fatalf("前置不成立：未挂档位时 add_intent 说明应含 FOFA 路由段：%s", unset.Description())
	}
	unsetPropsAll, _ := schemaOf(unset)["properties"].(map[string]any)
	if _, ok := unsetPropsAll["agent"]; !ok {
		t.Fatal("前置不成立：未挂档位时 add_intent 应带 agent 参数")
	}
	general := resolve(profileTestRuntime(&taskprofile.Runtime{Key: "general"}))
	redteam := resolve(profileTestRuntime(taskprofile.RuntimeFromDefinition(mustProfileDef(t, "redteam"))))

	// 空操作：通用档与未挂档位逐字段等价（描述 + schema 都一致）。
	if general.Description() != unset.Description() {
		t.Fatalf("通用档的 add_intent 描述漂了：%q vs %q", general.Description(), unset.Description())
	}
	genProps, _ := schemaOf(general)["properties"].(map[string]any)
	unsetProps, _ := schemaOf(unset)["properties"].(map[string]any)
	if len(genProps) != len(unsetProps) {
		t.Fatalf("通用档的 add_intent 参数漂了：%v vs %v", genProps, unsetProps)
	}
	for key := range unsetProps {
		if _, ok := genProps[key]; !ok {
			t.Fatalf("通用档丢了参数 %q", key)
		}
	}

	// 红队档：不再出现 FOFA 提示，也不再暴露 agent 路由参数；其余参数一个不少。
	if mentionsFofa(redteam.Description()) {
		t.Fatalf("红队档的 add_intent 说明仍教 FOFA 路由：%s", redteam.Description())
	}
	rtProps, _ := schemaOf(redteam)["properties"].(map[string]any)
	if _, ok := rtProps["agent"]; ok {
		t.Fatal("红队档的 add_intent 仍带 agent 参数")
	}
	for key := range unsetProps {
		if key == "agent" {
			continue
		}
		if _, ok := rtProps[key]; !ok {
			t.Fatalf("红队档的 add_intent 丢了参数 %q", key)
		}
	}
}

// findToolByName 在工具列表里按名字取一个工具（nil=没有）。
func findToolByName(tools []actool.CoreTool, name string) actool.CoreTool {
	for _, tool := range tools {
		if tool != nil && tool.Name() == name {
			return tool
		}
	}
	return nil
}

// TestEngineRunSlotPlanGatedByProfile 端到端：Engine.Run 装好档位之后才决定 slot 列表——红队档
// 任务的 slotPlans 里没有 fofa#1，通用档任务里有（同一套 worker slot 数量不变）。
func TestEngineRunSlotPlanGatedByProfile(t *testing.T) {
	for _, tc := range []struct {
		profile  string
		wantFofa bool
	}{
		{"general", true},
		{"redteam", false},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			m := profileContextTestManager(t)
			if _, err := m.pg.Exec(`UPDATE agents SET enabled=true WHERE key=$1`, FofaScoutAgentKey); err != nil {
				t.Fatalf("启用 fofa_scout: %v", err)
			}
			e := NewEngine(m)
			e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
			task := newProfileContextTask(t, m, e, tc.profile, "standard")
			e.Run(context.Background(), task)
			if !e.Started(task.ID) {
				t.Fatal("任务未启动")
			}
			value, ok := e.slotPlans.Load(task.ID)
			if !ok {
				t.Fatal("Engine.Run 没有落 slotPlans")
			}
			plan := value.(map[string]WorkerSlot)
			_, hasFofa := plan[FofaScoutSlotName]
			if hasFofa != tc.wantFofa {
				t.Fatalf("档位 %s 的 slotPlans 里 fofa#1 存在=%v，want %v（plan=%v）", tc.profile, hasFofa, tc.wantFofa, plan)
			}
			workers := 0
			for name, slot := range plan {
				if slot.AgentKey == "" && strings.HasPrefix(name, "work#") {
					workers++
				}
			}
			if workers == 0 {
				t.Fatalf("档位 %s 下没有普通 worker slot：%v", tc.profile, plan)
			}
		})
	}
}
