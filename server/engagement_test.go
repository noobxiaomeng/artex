package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/engagement"
)

// 作战模式：定义接口；建任务（默认档位、简报、禁止项、第一步种子意图）；
// 进度接口、人工确认、采纳演进；子任务继承。

type engagementFixture struct {
	t     *testing.T
	d     *db.DB
	m     *Manager
	s     *Server
	token string
}

func newEngagementFixture(t *testing.T) *engagementFixture {
	t.Helper()
	m := newTestManager(t, t.TempDir())
	s := newAdmissionTestServer(m, nil)
	// 建任务只看落库，不让引擎真的跑起来。
	s.engineRun = func(context.Context, *Task) {}
	s.jwtKey = []byte("engagement-test-key")
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return &engagementFixture{t: t, d: m.pg, m: m, s: s, token: token}
}

// do 发一个带登录态的请求，返回状态码与响应正文。
func (f *engagementFixture) do(method, path, body string) (int, []byte) {
	f.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// ownTask 登记一个测试任务：结束时删掉它种下的资产与库里的行（作战状态、约束、意图随任务级联）。
func (f *engagementFixture) ownTask(id int64) {
	f.t.Helper()
	f.t.Cleanup(func() {
		_, _ = f.d.Exec(`DELETE FROM assets WHERE $1::bigint = ANY(task_ids)`, id)
		_ = f.d.DeleteTask(id)
	})
}

// createTask 经接口建一个任务，返回建任务接口的回包。
func (f *engagementFixture) createTask(t *testing.T, body string) TaskDTO {
	t.Helper()
	code, raw := f.do("POST", "/api/tasks", body)
	if code != http.StatusCreated {
		t.Fatalf("%s：got %d %s", body, code, raw)
	}
	dto := decodeTo[TaskDTO](t, raw)
	id, err := strconv.ParseInt(dto.ID, 10, 64)
	if err != nil {
		t.Fatalf("任务 id %q：%v", dto.ID, err)
	}
	f.ownTask(id)
	return dto
}

// decodeTo 把响应解成一个新值。不复用调用方的变量：JSON 里缺省的字段会留着上一轮的值。
func decodeTo[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("响应不是 JSON：%v %s", err, raw)
	}
	return v
}

// constraintsOf 取任务的约束，按「种类 / 内容 / 来源」三列分开。
func constraintsOf(t *testing.T, f *engagementFixture, taskID int64) (kinds, texts, origins []string) {
	t.Helper()
	for _, c := range listConstraints(t, f, taskID) {
		kinds, texts, origins = append(kinds, c.Kind), append(texts, c.Text), append(origins, c.Origin)
	}
	return kinds, texts, origins
}

func listConstraints(t *testing.T, f *engagementFixture, taskID int64) []db.Constraint {
	t.Helper()
	list, err := f.d.Exploration(explorationIDOf(t, f, taskID)).ListConstraints()
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func explorationIDOf(t *testing.T, f *engagementFixture, taskID int64) int64 {
	t.Helper()
	row, err := f.d.GetTask(taskID)
	if err != nil || row == nil {
		t.Fatalf("GetTask(%d)：%v", taskID, err)
	}
	return row.ExplorationID
}

// intentSummaries 返回任务全部意图的 summary。
func intentSummaries(t *testing.T, f *engagementFixture, taskID int64) []string {
	t.Helper()
	intents, err := f.d.Exploration(explorationIDOf(t, f, taskID)).ListByKind(db.KindIntent, 10)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, node := range intents {
		var payload struct {
			Summary string `json:"summary"`
		}
		if err := json.Unmarshal(node.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		out = append(out, payload.Summary)
	}
	return out
}

// adoptedEvolutionIDs 返回这个任务采纳过的演进 id（按定义里的顺序）。
func adoptedEvolutionIDs(st taskEngagementDTO) []string {
	out := []string{}
	for _, evo := range st.Evolutions {
		if evo.AdoptedAt != "" {
			out = append(out, evo.ID)
		}
	}
	return out
}

func gateState(st taskEngagementDTO, gateID string) engagement.GateState {
	for _, stage := range st.Progress.Stages {
		for _, g := range stage.Gates {
			if g.ID == gateID {
				return g
			}
		}
	}
	return engagement.GateState{}
}

func TestEngagementModesEndpoints(t *testing.T) {
	f := newEngagementFixture(t)
	code, raw := f.do("GET", "/api/engagement/modes", "")
	if code != http.StatusOK {
		t.Fatalf("got %d %s", code, raw)
	}
	list := decodeTo[engagementModesDTO](t, raw)
	keys := []string{}
	for _, m := range list.Modes {
		keys = append(keys, m.Key)
		if m.Route == "" || m.Brief != "" || len(m.DenyConstraints) == 0 || len(m.Stages) == 0 {
			t.Fatalf("%s：列表项缺路线 / 禁止项，或不该带简报：%+v", m.Key, m)
		}
	}
	if want := []string{"src", "crowdtest", "code-audit", "greybox", "redteam", "ctf", "compliance"}; !reflect.DeepEqual(keys, want) {
		t.Fatalf("展示顺序：%v", keys)
	}
	if list.Meta.Boxes["black"] != "纯黑盒" || list.Meta.Exposures["stealth"] == "" || list.Meta.Categories["bounty"] == "" {
		t.Fatalf("标签中文名：%+v", list.Meta)
	}

	// 详情：默认按模式自带的档位出简报；SRC 那条「目标自己泄露的源码」只对红队档出现。
	code, raw = f.do("GET", "/api/engagement/modes/src", "")
	if code != http.StatusOK {
		t.Fatalf("got %d %s", code, raw)
	}
	mode := decodeTo[engagementModeDTO](t, raw)
	if mode.Key != "src" || mode.Profile != "src" || !strings.HasPrefix(mode.Brief, engagement.BriefMarker) ||
		strings.Contains(mode.Brief, "目标自己泄露的源码") || !strings.Contains(mode.Brief, "获取源码的合法途径") {
		t.Fatalf("src 默认档位的简报：profile=%s brief=%.200q", mode.Profile, mode.Brief)
	}
	_, raw = f.do("GET", "/api/engagement/modes/src?profile=redteam", "")
	if mode = decodeTo[engagementModeDTO](t, raw); !strings.Contains(mode.Brief, "目标自己泄露的源码") {
		t.Fatalf("红队档的简报应带上泄露源码那条：%.200q", mode.Brief)
	}
	// CTF 竞赛绑通用档；automation 段按线上格式下发（建任务页的覆盖度复选框读的就是这两个键），
	// 没写这一段的模式（src）不下发这两个键——缺省就是全开。
	for key, wantCTF := range map[string]bool{"ctf": true, "src": false} {
		_, raw = f.do("GET", "/api/engagement/modes/"+key, "")
		mode = decodeTo[engagementModeDTO](t, raw)
		var wire struct {
			Automation struct {
				Coverage   *bool `json:"coverage"`
				AutoReview *bool `json:"auto_review"`
			} `json:"automation"`
		}
		if err := json.Unmarshal(raw, &wire); err != nil {
			t.Fatalf("%s：响应不是 JSON：%v", key, err)
		}
		if wantCTF {
			if mode.Profile != "general" || mode.Route == "" || !mode.SeedFirstIntent {
				t.Fatalf("ctf：profile=%s route=%q seed_first_intent=%v", mode.Profile, mode.Route, mode.SeedFirstIntent)
			}
			if wire.Automation.Coverage == nil || *wire.Automation.Coverage || wire.Automation.AutoReview == nil || *wire.Automation.AutoReview {
				t.Fatalf("ctf 的 automation 应是 coverage=false、auto_review=false：%s", raw)
			}
			continue
		}
		if wire.Automation.Coverage != nil || wire.Automation.AutoReview != nil {
			t.Fatalf("%s 没写 automation，不该下发这两个键：%s", key, raw)
		}
	}

	for path, want := range map[string]int{
		"/api/engagement/modes/nope":          http.StatusNotFound,
		"/api/engagement/modes/src?profile=":  http.StatusOK,
		"/api/engagement/modes/src?profile=x": http.StatusBadRequest,
	} {
		if code, raw := f.do("GET", path, ""); code != want {
			t.Fatalf("%s：got %d %s want %d", path, code, raw, want)
		}
	}
}

func TestCreateTaskRejectsUnknownEngagementMode(t *testing.T) {
	s := &Server{}
	w := httptest.NewRecorder()
	s.createTask(w, httptest.NewRequest("POST", "/api/tasks",
		strings.NewReader(`{"description":"test","goal":"test","engagement_mode":"nope"}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestCreateTaskEngagementMode(t *testing.T) {
	f := newEngagementFixture(t)
	src, _ := engagementModes().Get("src")
	taskID := func(dto TaskDTO) int64 {
		t.Helper()
		id, err := strconv.ParseInt(dto.ID, 10, 64)
		if err != nil {
			t.Fatalf("任务 id %q：%v", dto.ID, err)
		}
		return id
	}

	// 没给档位 → 模式默认的 src 档；简报拼进描述；禁止项随任务落库；种子意图是模式的第一步。
	plain := "测试 https://engagement-create.example.test 的主站"
	dto := f.createTask(t, `{"description":"`+plain+`","goal":"找出可提交的漏洞","engagement_mode":"src","seed_first_intent":true}`)
	id := taskID(dto)
	if dto.EngagementMode != "src" || dto.Profile != "src" || dto.Mode != "src" || dto.Stance != "standard" {
		t.Fatalf("建任务返回：mode=%q profile=%q mode 列=%q stance=%q", dto.EngagementMode, dto.Profile, dto.Mode, dto.Stance)
	}
	if !strings.HasPrefix(dto.Description, plain+"\n\n"+engagement.BriefMarker) {
		t.Fatalf("描述应以用户原文起头、接作战简报：%.200q", dto.Description)
	}
	// 内存句柄上能取回不带简报的原文。
	task, ok := f.m.Task(dto.ID)
	if !ok || task.engagementMode() != "src" || taskDescriptionCore(task) != plain {
		t.Fatalf("内存句柄：found=%v mode=%q core=%q", ok, task.engagementMode(), taskDescriptionCore(task))
	}
	constraints := listConstraints(t, f, id)
	texts := []string{}
	for _, c := range constraints {
		if c.Kind != "deny" || c.Origin != "mode" {
			t.Fatalf("禁止项应是来源为 mode 的 deny：%+v", constraints)
		}
		texts = append(texts, c.Text)
	}
	if !reflect.DeepEqual(texts, src.DenyConstraints()) || len(texts) != 3 {
		t.Fatalf("禁止项：%v", texts)
	}
	if summaries := intentSummaries(t, f, id); len(summaries) != 1 || summaries[0] != src.SeedIntent() || summaries[0] == "" {
		t.Fatalf("种子意图应是模式的第一步：%q", summaries)
	}

	// 显式给了档位就按给的来，不被模式默认档位顶掉。
	dto = f.createTask(t, `{"description":"https://engagement-red.example.test","goal":"g","engagement_mode":"redteam","profile":"general"}`)
	if dto.Profile != "general" || dto.EngagementMode != "redteam" {
		t.Fatalf("显式档位：profile=%q mode=%q", dto.Profile, dto.EngagementMode)
	}

	// 模式约定了默认下发种子意图（ctf）、又没定义第一步：走默认的「完成任务目标」，描述里不带简报。
	// CTF 竞赛 2026-12-10 起绑通用档（老大定：能力边界全开）。
	dto = f.createTask(t, `{"description":"https://engagement-ctf.example.test","goal":"拿 flag","engagement_mode":"ctf"}`)
	if dto.Profile != "general" {
		t.Fatalf("ctf 默认档位：%q", dto.Profile)
	}
	if summaries := intentSummaries(t, f, taskID(dto)); len(summaries) != 1 ||
		!strings.HasPrefix(summaries[0], "完成任务目标：") || strings.Contains(summaries[0], engagement.BriefMarker) {
		t.Fatalf("ctf 的种子意图：%q", summaries)
	}

	// 不选模式、没明说种子意图：老行为不变。
	dto = f.createTask(t, `{"description":"https://engagement-plain.example.test","goal":"g"}`)
	if dto.EngagementMode != "" || dto.Profile != "general" || dto.Description != "https://engagement-plain.example.test" {
		t.Fatalf("不选模式：mode=%q profile=%q desc=%q", dto.EngagementMode, dto.Profile, dto.Description)
	}
	if n := len(listConstraints(t, f, taskID(dto))); n != 0 {
		t.Fatalf("不选模式不该有约束：n=%d", n)
	}
	if n := len(intentSummaries(t, f, taskID(dto))); n != 0 {
		t.Fatalf("没开种子意图就不该有意图：n=%d", n)
	}
}

func TestTaskEngagementEndpoints(t *testing.T) {
	f := newEngagementFixture(t)
	src, _ := engagementModes().Get("src")
	created, err := f.m.CreateTaskWithOptions("https://engagement-prog.example.test", "goal",
		db.TaskCreateOptions{EngagementMode: "src", Constraints: modeDenyConstraints(src)})
	if err != nil {
		t.Fatal(err)
	}
	createdID := taskNumber(created)
	f.ownTask(createdID)
	id := strconv.FormatInt(createdID, 10)
	base := "/api/tasks/" + id + "/engagement"
	get := func() taskEngagementDTO {
		t.Helper()
		code, raw := f.do("GET", base, "")
		if code != http.StatusOK {
			t.Fatalf("got %d %s", code, raw)
		}
		st := decodeTo[taskEngagementDTO](t, raw)
		if gateState(st, "src-intake-read").ID == "" {
			t.Fatalf("响应里找不到闸门 src-intake-read：%+v", st)
		}
		return st
	}

	// 空任务：停在第一阶段，没有任何闸门过；快照与任务上的当前阶段都落了库。
	st := get()
	if st.TaskID != id || st.Mode != "src" || st.ModeName != src.Name || st.Progress.CurrentStage != "src-intake" ||
		st.Progress.CurrentIndex != 0 || st.Progress.AllDone || len(st.Evolutions) != len(src.Evolutions) ||
		len(adoptedEvolutionIDs(st)) != 0 || len(st.ManualGates) != 0 {
		t.Fatalf("初始状态：%+v", st)
	}
	if g := gateState(st, "src-intake-read"); g.Passed || g.By != "" {
		t.Fatalf("空任务的闸门不该过：%+v", g)
	}
	if created.engagementStage() != "src-intake" {
		t.Fatalf("内存句柄的当前阶段：%q", created.engagementStage())
	}
	state, err := f.d.GetTaskEngagement(t.Context(), createdID)
	if err != nil || state.Snapshot.CurrentStage != "src-intake" || len(state.ManualGates) != 0 {
		t.Fatalf("落库的快照：%+v err=%v", state.Snapshot, err)
	}
	row, err := f.d.GetTask(createdID)
	if err != nil || row.EngagementStage != "src-intake" {
		t.Fatalf("任务上的当前阶段：err=%v stage=%q", err, row.EngagementStage)
	}

	// 人工确认：按数据判定的闸门改不了；不存在的闸门、坏 JSON 都是 400。
	for body, want := range map[string]int{
		`{"gate_id":"src-intake-read","passed":true}`: http.StatusBadRequest,
		`{"gate_id":"nope","passed":true}`:            http.StatusBadRequest,
		`{`:                                           http.StatusBadRequest,
	} {
		if code, raw := f.do("PUT", base+"/gates", body); code != want {
			t.Fatalf("%s：got %d %s want %d", body, code, raw, want)
		}
	}
	// 请求体有上限：超大的回 413（两个写接口一样）。
	oversized := `{"gate_id":"` + strings.Repeat("x", (64<<10)+1) + `"}`
	if code, raw := f.do("PUT", base+"/gates", oversized); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("超大的闸门请求体：got %d %s", code, raw)
	}
	if code, raw := f.do("POST", base+"/evolutions", oversized); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("超大的演进请求体：got %d %s", code, raw)
	}
	// 审批闸门可以人工过，但不阻塞推进。
	code, raw := f.do("PUT", base+"/gates", `{"gate_id":"src-recon-serial","passed":true}`)
	if code != http.StatusOK {
		t.Fatalf("got %d %s", code, raw)
	}
	st = decodeTo[taskEngagementDTO](t, raw)
	if g := gateState(st, "src-recon-serial"); !g.Passed || g.By != engagement.ByManual || !st.ManualGates["src-recon-serial"] {
		t.Fatalf("审批闸门：%+v gates=%v", g, st.ManualGates)
	}
	// 能人工确认的闸门也可以明确取消（优先于数据条件）。
	_, raw = f.do("PUT", base+"/gates", `{"gate_id":"src-triage-classified","passed":false}`)
	st = decodeTo[taskEngagementDTO](t, raw)
	if g := gateState(st, "src-triage-classified"); g.Passed || g.By != engagement.ByManual {
		t.Fatalf("明确取消：%+v", g)
	}
	// 省略 passed = 撤回这条人工记录，回到按数据判定。
	_, raw = f.do("PUT", base+"/gates", `{"gate_id":"src-triage-classified"}`)
	st = decodeTo[taskEngagementDTO](t, raw)
	if g := gateState(st, "src-triage-classified"); g.Passed || g.By != "" {
		t.Fatalf("撤回后：%+v", g)
	}
	if _, has := st.ManualGates["src-triage-classified"]; has {
		t.Fatalf("撤回后不该还留着人工记录：%v", st.ManualGates)
	}

	// 有了资产：第一阶段按数据通过，当前阶段走到分诊。规划循环每轮后刷的就是这条路。
	if _, err := f.d.Exec(`INSERT INTO assets(type,domain,task_ids) VALUES('subdomain','engagement-prog.example.test',ARRAY[$1::bigint])`, createdID); err != nil {
		t.Fatal(err)
	}
	f.s.engine.refreshEngagement(created)
	st = get()
	if g := gateState(st, "src-intake-read"); !g.Passed || g.By != engagement.BySignal {
		t.Fatalf("有资产后：%+v", g)
	}
	if st.Progress.CurrentStage != "src-triage" || st.Progress.CurrentIndex != 1 || created.engagementStage() != "src-triage" {
		t.Fatalf("当前阶段：%s %d mem=%q", st.Progress.CurrentStage, st.Progress.CurrentIndex, created.engagementStage())
	}

	// 采纳演进：带 to_stage 的把当前阶段定过去；带 to_mode 的只记录。
	code, raw = f.do("POST", base+"/evolutions", `{"evolution_id":"src-evo-shell"}`)
	if code != http.StatusOK {
		t.Fatalf("got %d %s", code, raw)
	}
	st = decodeTo[taskEngagementDTO](t, raw)
	if st.StageOverride != "src-verify" || st.Progress.CurrentStage != "src-verify" || st.Progress.CurrentIndex != 3 {
		t.Fatalf("采纳 src-evo-shell：override=%q stage=%s idx=%d", st.StageOverride, st.Progress.CurrentStage, st.Progress.CurrentIndex)
	}
	// 定阶段只是「现在在哪」以人定的为准：分诊自己没过还是没过。
	if st.Progress.Stages[1].Done || st.Progress.AllDone {
		t.Fatalf("定阶段不改各阶段过没过：stages[1].done=%v all_done=%v", st.Progress.Stages[1].Done, st.Progress.AllDone)
	}
	if got := adoptedEvolutionIDs(st); !reflect.DeepEqual(got, []string{"src-evo-shell"}) {
		t.Fatalf("采纳标记：%v", got)
	}
	_, raw = f.do("POST", base+"/evolutions", `{"evolution_id":"src-evo-leak"}`)
	st = decodeTo[taskEngagementDTO](t, raw)
	if st.Progress.CurrentStage != "src-verify" {
		t.Fatalf("to_mode 只记录，不改当前阶段：%s", st.Progress.CurrentStage)
	}
	if got := adoptedEvolutionIDs(st); !reflect.DeepEqual(got, []string{"src-evo-leak", "src-evo-shell"}) {
		t.Fatalf("采纳标记：%v", got)
	}
	if code, raw := f.do("POST", base+"/evolutions", `{"evolution_id":"nope"}`); code != http.StatusBadRequest {
		t.Fatalf("got %d %s", code, raw)
	}
	if state, err = f.d.GetTaskEngagement(t.Context(), createdID); err != nil || len(state.Evolutions) != 2 || state.StageOverride != "src-verify" {
		t.Fatalf("落库的演进：%+v override=%q err=%v", state.Evolutions, state.StageOverride, err)
	}

	// 清掉全部人工确认；演进记录保留。
	code, raw = f.do("DELETE", base+"/gates", "")
	if code != http.StatusOK {
		t.Fatalf("got %d %s", code, raw)
	}
	st = decodeTo[taskEngagementDTO](t, raw)
	if len(st.ManualGates) != 0 || gateState(st, "src-recon-serial").By != "" || st.StageOverride != "src-verify" {
		t.Fatalf("清人工确认：gates=%v by=%q override=%q", st.ManualGates, gateState(st, "src-recon-serial").By, st.StageOverride)
	}

	// 任务详情带着模式与当前阶段（列表徽章用）。
	code, raw = f.do("GET", "/api/tasks/"+id, "")
	if code != http.StatusOK {
		t.Fatalf("got %d %s", code, raw)
	}
	dto := decodeTo[TaskDTO](t, raw)
	if dto.EngagementMode != "src" || dto.EngagementStage != "src-verify" {
		t.Fatalf("任务详情：mode=%q stage=%q", dto.EngagementMode, dto.EngagementStage)
	}
}

func TestTaskEngagementUnboundTask(t *testing.T) {
	f := newEngagementFixture(t)
	plain, err := f.m.CreateTaskWithOptions("https://engagement-unbound.example.test", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	plainID := taskNumber(plain)
	f.ownTask(plainID)
	base := "/api/tasks/" + strconv.FormatInt(plainID, 10) + "/engagement"
	for method, path := range map[string]string{
		"GET": base, "PUT": base + "/gates", "DELETE": base + "/gates", "POST": base + "/evolutions",
	} {
		if code, raw := f.do(method, path, `{}`); code != http.StatusNotFound {
			t.Fatalf("%s %s：got %d %s", method, path, code, raw)
		}
	}
	// 没绑模式的任务，规划循环后的刷新是空操作。
	f.s.engine.refreshEngagement(plain)
	if plain.engagementStage() != "" {
		t.Fatalf("不该有当前阶段：%q", plain.engagementStage())
	}
	for _, path := range []string{"/api/tasks/999999999/engagement/gates", "/api/tasks/not-a-number/engagement/gates"} {
		if code, raw := f.do("PUT", path, `{}`); code != http.StatusNotFound {
			t.Fatalf("%s：got %d %s", path, code, raw)
		}
	}
}

func TestInheritEngagement(t *testing.T) {
	f := newEngagementFixture(t)
	redteam, _ := engagementModes().Get("redteam")
	parent, err := f.m.CreateTaskWithOptions("https://engagement-parent.example.test", "goal",
		db.TaskCreateOptions{EngagementMode: "redteam", Constraints: modeDenyConstraints(redteam)})
	if err != nil {
		t.Fatal(err)
	}
	f.ownTask(taskNumber(parent))

	var opts db.TaskCreateOptions
	got := inheritEngagement(parent, "子任务描述", &opts)
	texts := []string{}
	for _, c := range opts.Constraints {
		texts = append(texts, c.Text)
	}
	if opts.EngagementMode != "redteam" || !reflect.DeepEqual(texts, redteam.DenyConstraints()) || opts.Profile != "" ||
		!strings.HasPrefix(got, "子任务描述\n\n"+engagement.BriefMarker) {
		t.Fatalf("继承：mode=%q constraints=%v desc=%.80q profile=%q", opts.EngagementMode, texts, got, opts.Profile)
	}

	// 父任务没绑模式、或根本没有父任务：什么都不改。
	for _, unbound := range []*Task{nil, {ID: "1"}} {
		opts = db.TaskCreateOptions{}
		if got := inheritEngagement(unbound, "子任务描述", &opts); got != "子任务描述" || opts.EngagementMode != "" || len(opts.Constraints) != 0 ||
			opts.CoverageEnabled != nil {
			t.Fatalf("不该继承：%q %+v", got, opts)
		}
	}

	// 自动化默认值也跟着模式：CTF 竞赛不算资产覆盖度。调用方明说了的保留。
	ctf, _ := engagementModes().Get("ctf")
	parent, err = f.m.CreateTaskWithOptions("https://engagement-parent.example.test", "goal",
		db.TaskCreateOptions{EngagementMode: "ctf", Constraints: modeDenyConstraints(ctf)})
	if err != nil {
		t.Fatal(err)
	}
	f.ownTask(taskNumber(parent))
	opts = db.TaskCreateOptions{}
	inheritEngagement(parent, "子任务描述", &opts)
	if opts.CoverageEnabled == nil || *opts.CoverageEnabled {
		t.Fatalf("CTF 模式的子任务应沿用「不算覆盖度」：%+v", opts.CoverageEnabled)
	}
	yes := true
	opts = db.TaskCreateOptions{CoverageEnabled: &yes}
	inheritEngagement(parent, "子任务描述", &opts)
	if opts.CoverageEnabled == nil || !*opts.CoverageEnabled {
		t.Fatalf("调用方明说了的覆盖度开关不该被改：%+v", opts.CoverageEnabled)
	}
}
