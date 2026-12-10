package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/taskprofile"
)

// 本文件钉住任务 15 的 server 层：PUT /api/tasks/{id}/profile 的预览/确认/审计/冻结复核/
// 失效钩子/告知取用/finding provenance/可用性提示/快照缺失不启动。连库段沿用
// profileAPITestServer（HTTP）与 profileContextTestManager（引擎）；纯函数段（taskProfileDiffs）
// 不连库。所有连库用例自建自清，只动本用例自己的行。

func boolPtr(v bool) *bool { return &v }

// putTaskProfileHTTP 发一次换档请求。confirm==nil 表示请求体不带 confirm（走预览）。
func putTaskProfileHTTP(t *testing.T, h http.Handler, token string, id int64, profile, stance string, confirm *bool) *httptest.ResponseRecorder {
	t.Helper()
	body := map[string]any{"profile": profile}
	if stance != "" {
		body["stance"] = stance
	}
	if confirm != nil {
		body["confirm"] = *confirm
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPut, "/api/tasks/"+strconv.FormatInt(id, 10)+"/profile", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

type profilePreviewResp struct {
	NeedConfirm bool   `json:"need_confirm"`
	Changed     bool   `json:"changed"`
	Profile     string `json:"profile"`
	Stance      string `json:"stance"`
	From        struct {
		Profile string `json:"profile"`
		Version string `json:"version"`
	} `json:"from"`
	To struct {
		Profile string `json:"profile"`
		Version string `json:"version"`
	} `json:"to"`
	Diffs []string `json:"diffs"`
}

func decodePreview(t *testing.T, rec *httptest.ResponseRecorder) profilePreviewResp {
	t.Helper()
	var resp profilePreviewResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode preview body: %v (%s)", err, rec.Body.String())
	}
	return resp
}

func diffsContain(diffs []string, sub string) bool {
	for _, d := range diffs {
		if strings.Contains(d, sub) {
			return true
		}
	}
	return false
}

func serverSwitchAuditCount(t *testing.T, d *db.DB, id int64) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM task_profile_switches WHERE task_id=$1`, id).Scan(&n); err != nil {
		t.Fatalf("统计审计行: %v", err)
	}
	return n
}

func readSwitchNotice(t *testing.T, d *db.DB, id int64) string {
	t.Helper()
	var notice string
	if err := d.QueryRow(`SELECT COALESCE(profile_switch_notice,'') FROM tasks WHERE id=$1`, id).Scan(&notice); err != nil {
		t.Fatalf("读取告知列: %v", err)
	}
	return notice
}

// TestTaskProfileSwitchPreviewNeedsConfirm 预览不带 confirm → 400 need_confirm（体里无 error），
// from/to 齐备、diffs 只列真的会变的项；换到 src 时 diffs 必须出现「低危闸」。
func TestTaskProfileSwitchPreviewNeedsConfirm(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	task := modeSwitchTask(t, s, "general")
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}

	rec := putTaskProfileHTTP(t, h, token, id, "redteam", "standard", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("预览 = %d，want 400：%s", rec.Code, rec.Body.String())
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &rawMap); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if _, hasErr := rawMap["error"]; hasErr {
		t.Fatalf("预览 400 不应带 error 键：%s", rec.Body.String())
	}
	resp := decodePreview(t, rec)
	if !resp.NeedConfirm {
		t.Fatalf("need_confirm = false，want true")
	}
	if resp.From.Profile != "general" || resp.To.Profile != "redteam" {
		t.Fatalf("from/to = %q/%q，want general/redteam", resp.From.Profile, resp.To.Profile)
	}
	if resp.To.Version == "" {
		t.Fatal("to.version 为空")
	}
	// 通用档 2026-12-10 起不带禁用项、不启用只取证规则类、审批 1 秒放行：换到红队档这三样都会变。
	for _, want := range []string{"范围外地址动作", "初始范围", "禁用技能", "禁用 MCP", "目标侧破坏动作", "审批超时"} {
		if !diffsContain(resp.Diffs, want) {
			t.Fatalf("diffs 缺 %q：%v", want, resp.Diffs)
		}
	}
	if diffsContain(resp.Diffs, "低危闸") {
		t.Fatalf("general→redteam 不该列「低危闸」（两档都是 false）：%v", resp.Diffs)
	}
	if diffsContain(resp.Diffs, "只取证规则类") {
		t.Fatalf("general→redteam 不该列「只取证规则类」（两档都不启用）：%v", resp.Diffs)
	}
	if profile, _, _, _ := taskProfileRow(t, d, id); profile != "general" {
		t.Fatalf("预览改动了库里的档位：%q", profile)
	}
	if n := serverSwitchAuditCount(t, d, id); n != 0 {
		t.Fatalf("预览写了 %d 条审计", n)
	}

	// 同一用例再预览 src：这次 diffs 必须出现「低危闸」（false→true）与「只取证规则类」（关 → 开）。
	rec2 := putTaskProfileHTTP(t, h, token, id, "src", "", nil)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("预览 src = %d，want 400：%s", rec2.Code, rec2.Body.String())
	}
	resp2 := decodePreview(t, rec2)
	for _, want := range []string{"低危闸", "只取证规则类"} {
		if !diffsContain(resp2.Diffs, want) {
			t.Fatalf("general→src diffs 缺 %q：%v", want, resp2.Diffs)
		}
	}
	if diffsContain(resp2.Diffs, "禁用技能") {
		t.Fatalf("general→src 不该列技能差异（两档都不禁技能）：%v", resp2.Diffs)
	}
}

// TestTaskProfileSwitchOKRefreshesRuntimeAndView 带 confirm 换到 redteam：库/审计/缓存/内存句柄
// 四层一致，且 GET /api/tasks/{id} 立刻返回新档位与新版本（R11）。
func TestTaskProfileSwitchOKRefreshesRuntimeAndView(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	task := modeSwitchTask(t, s, "general")
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	// 预热缓存成 general（否则 ① 的 ctx 上没有 Runtime）。
	if _, err := profileRuntimeForTask(d, task); err != nil {
		t.Fatalf("预热缓存: %v", err)
	}
	def, err := taskprofile.Load("redteam")
	if err != nil {
		t.Fatal(err)
	}

	rec := putTaskProfileHTTP(t, h, token, id, "redteam", "standard", boolPtr(true))
	if rec.Code != http.StatusOK {
		t.Fatalf("确认换档 = %d，want 200：%s", rec.Code, rec.Body.String())
	}
	resp := decodePreview(t, rec)
	if !resp.Changed {
		t.Fatalf("changed = false，want true：%s", rec.Body.String())
	}
	if resp.To.Profile != "redteam" {
		t.Fatalf("to.profile = %q，want redteam", resp.To.Profile)
	}
	// ① 库
	if profile, _, _, _ := taskProfileRow(t, d, id); profile != "redteam" {
		t.Fatalf("库里 profile = %q，want redteam", profile)
	}
	if n := serverSwitchAuditCount(t, d, id); n != 1 {
		t.Fatalf("审计行数 = %d，want 1", n)
	}
	// ② 失效钩子：缓存重建为 redteam
	if cached, ok := lastProfileRuntime.Load(task.ID); !ok {
		t.Fatal("换档后缓存里没有该任务")
	} else if got := cached.(*taskprofile.Runtime); got.Key != "redteam" {
		t.Fatalf("换档后缓存 Key = %q，want redteam", got.Key)
	}
	// ③ GET 详情返回新档位与新版本
	detail := getTaskProfileDTO(t, h, token, task.ID)
	if detail.Profile != "redteam" || detail.ProfileVersion != def.Version {
		t.Fatalf("换档后详情 profile/version = %q/%q，want redteam/%q", detail.Profile, detail.ProfileVersion, def.Version)
	}
}

// TestTaskProfileSwitchSameTargetIsNoop 同档同口径再确认一次 → 200 changed:false，不留痕，不刷缓存。
func TestTaskProfileSwitchSameTargetIsNoop(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	task := modeSwitchTask(t, s, "general")
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	pre, err := profileRuntimeForTask(d, task)
	if err != nil {
		t.Fatalf("预热缓存: %v", err)
	}
	_, _, _, snapBefore := taskProfileRow(t, d, id)

	rec := putTaskProfileHTTP(t, h, token, id, "general", "standard", boolPtr(true))
	if rec.Code != http.StatusOK {
		t.Fatalf("同档确认 = %d，want 200：%s", rec.Code, rec.Body.String())
	}
	resp := decodePreview(t, rec)
	if resp.Changed {
		t.Fatalf("同档确认 changed = true，want false：%s", rec.Body.String())
	}
	if n := serverSwitchAuditCount(t, d, id); n != 0 {
		t.Fatalf("同档确认写了 %d 条审计", n)
	}
	if notice := readSwitchNotice(t, d, id); notice != "" {
		t.Fatalf("同档确认写了告知 %q", notice)
	}
	if _, _, _, snapAfter := taskProfileRow(t, d, id); snapAfter != snapBefore {
		t.Fatalf("同档确认改写了快照：%s → %s", snapBefore, snapAfter)
	}
	if cached, ok := lastProfileRuntime.Load(task.ID); !ok || cached.(*taskprofile.Runtime) != pre {
		t.Fatal("同档确认刷新了缓存（应保持原指针不动）")
	}
}

// TestProfileSwitchRuleMatchUsesNewProfile R11：换档后拦截规则立即按新档生效（同进程、同一组缓存）。
func TestProfileSwitchRuleMatchUsesNewProfile(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "general", "standard")
	ic := m.interceptor
	ic.SetProfilePolicyResolver(func(ctx context.Context) *intercept.ProfilePolicy {
		return intercept.PolicyFromRuntime(taskprofile.RuntimeFrom(ctx))
	})
	if _, err := profileRuntimeForTask(m.pg, task); err != nil {
		t.Fatalf("预热 general 缓存: %v", err)
	}
	input := []byte(`{"command":"psql -c 'DROP TABLE t'","text":"psql -c 'DROP TABLE t'"}`)

	ctxBefore := e.execContextFor(context.Background(), task.ID)
	if rt := taskprofile.RuntimeFrom(ctxBefore); rt == nil || rt.Key != "general" {
		t.Fatalf("换档前 Runtime Key = %v，want general", rt)
	}
	decBefore, matched := ic.MatchCtx(ctxBefore, "bash", input)
	if !matched {
		t.Fatal("换档前 DROP TABLE 应命中规则")
	}
	if decBefore.Action != "deny" {
		t.Fatalf("general 下 DROP TABLE 动作 = %q，want deny", decBefore.Action)
	}

	id, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := m.pg.SwitchTaskProfile(id, "redteam", "standard", "human"); err != nil {
		t.Fatalf("换档: %v", err)
	}
	s := failOpenServer(m, e)
	s.applyProfileRuntimeSwitch(id)
	if err := s.refreshTaskProfileView(id, "redteam"); err != nil {
		t.Fatalf("刷新内存句柄: %v", err)
	}

	ctxAfter := e.execContextFor(context.Background(), task.ID)
	if rt := taskprofile.RuntimeFrom(ctxAfter); rt == nil || rt.Key != "redteam" {
		t.Fatalf("换档后 Runtime Key = %v，want redteam", rt)
	}
	decAfter, matched := ic.MatchCtx(ctxAfter, "bash", input)
	if !matched {
		t.Fatal("换档后 DROP TABLE 应命中规则")
	}
	if decAfter.Action != "ask" || !decAfter.TimeoutEnabled || decAfter.TimeoutSeconds != 600 || decAfter.TimeoutAction != "deny" {
		t.Fatalf("redteam 下 DROP TABLE 应为 ask/600s/deny，实际 action=%q enabled=%v secs=%d taction=%q",
			decAfter.Action, decAfter.TimeoutEnabled, decAfter.TimeoutSeconds, decAfter.TimeoutAction)
	}
}

// TestSwitchHookOverridesWorkerRuntime R11：换档钩子先清旧档缓存、再按库重建；换档覆盖旧值；
// 重建失败时不回写旧档（失效关闭）。
func TestSwitchHookOverridesWorkerRuntime(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "general", "standard")
	s := failOpenServer(m, e)
	id, _ := strconv.ParseInt(task.ID, 10, 64)

	// 预热缓存为 general。
	before, err := profileRuntimeForTask(m.pg, task)
	if err != nil || before == nil || before.Key != "general" {
		t.Fatalf("预热 general 缓存: pr=%v err=%v", before, err)
	}
	// 库里真换到 redteam。
	if _, err := m.pg.SwitchTaskProfile(id, "redteam", "standard", "human"); err != nil {
		t.Fatalf("换档: %v", err)
	}
	s.applyProfileRuntimeSwitch(id)
	// 重建后缓存 Key。
	cached, ok := lastProfileRuntime.Load(task.ID)
	if !ok {
		t.Fatal("applyProfileRuntimeSwitch 后缓存里应有 redteam")
	}
	if got := cached.(*taskprofile.Runtime); got.Key != "redteam" {
		t.Fatalf("钩子重建后缓存 Key = %q，want redteam", got.Key)
	}
	// execContextFor 拿到 redteam；同档再取是同一指针。
	rt := taskprofile.RuntimeFrom(e.execContextFor(context.Background(), task.ID))
	if rt == nil || rt.Key != "redteam" {
		t.Fatalf("execContextFor Runtime Key = %v，want redteam", rt)
	}
	again := taskprofile.RuntimeFrom(e.execContextFor(context.Background(), task.ID))
	if again != rt {
		t.Fatalf("同一档重复 execContextFor 应返回同一指针：%p vs %p", again, rt)
	}
	// Stance/StanceTail 与 profileRuntimeForTask 一次读库结果逐字段相同（R11：复用 profileRuntimeForTask）。
	fresh, err := profileRuntimeForTask(m.pg, task)
	if err != nil {
		t.Fatalf("profileRuntimeForTask: %v", err)
	}
	if rt.Stance != fresh.Stance || rt.StanceTail != fresh.StanceTail {
		t.Fatalf("Stance/StanceTail = %q/%q，want %q/%q", rt.Stance, rt.StanceTail, fresh.Stance, fresh.StanceTail)
	}

	// 反向：库里换回 general，钩子重建 general；给父 ctx 装 redteam Runtime，execContextFor 仍应给 general。
	if _, err := m.pg.SwitchTaskProfile(id, "general", "standard", "human"); err != nil {
		t.Fatalf("换回 general: %v", err)
	}
	s.applyProfileRuntimeSwitch(id)
	redRT := &taskprofile.Runtime{Key: "redteam"}
	ctxWithRed := taskprofile.WithRuntime(context.Background(), redRT)
	if got := taskprofile.RuntimeFrom(e.execContextFor(ctxWithRed, task.ID)); got == nil || got.Key != "general" {
		t.Fatalf("换回 general 后 execContextFor 应给 general（缓存覆盖手上那份），got %+v", got)
	}

	// 失效关闭：预热 redteam 缓存后把快照置坏，applyProfileRuntimeSwitch 应清缓存且不回写旧档。
	if _, err := m.pg.SwitchTaskProfile(id, "redteam", "standard", "human"); err != nil {
		t.Fatalf("再换到 redteam: %v", err)
	}
	if _, err := profileRuntimeForTask(m.pg, task); err != nil {
		t.Fatalf("预热 redteam 缓存: %v", err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, id); err != nil {
		t.Fatalf("破坏快照: %v", err)
	}
	s.applyProfileRuntimeSwitch(id)
	if _, ok := lastProfileRuntime.Load(task.ID); ok {
		t.Fatal("重建失败后缓存里不该还有该任务（应清空、不回写旧档）")
	}
	if got := taskprofile.RuntimeFrom(e.execContextFor(context.Background(), task.ID)); got != nil {
		t.Fatalf("重建失败后 execContextFor 应无 Runtime，got %+v", got)
	}
}

// TestTaskProfileSwitchUnknownAndBadStanceAre400 未知档位与非法口径都回 400（不是 500），库不动。
func TestTaskProfileSwitchUnknownAndBadStanceAre400(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	task := modeSwitchTask(t, s, "general")
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}

	rec := putTaskProfileHTTP(t, h, token, id, "yolo", "", boolPtr(true))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("profile=yolo = %d，want 400：%s", rec.Code, rec.Body.String())
	}
	var unknownResp struct {
		Profiles []string `json:"profiles"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &unknownResp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(unknownResp.Profiles) != 3 || unknownResp.Profiles[0] != "general" || unknownResp.Profiles[1] != "redteam" || unknownResp.Profiles[2] != "src" {
		t.Fatalf("profiles = %v，want [general redteam src]", unknownResp.Profiles)
	}
	if profile, _, _, _ := taskProfileRow(t, d, id); profile != "general" {
		t.Fatalf("未知档位改动了库：profile=%q", profile)
	}

	rec2 := putTaskProfileHTTP(t, h, token, id, "src", "yolo", boolPtr(true))
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("非法口径 = %d，want 400（不是 500）：%s", rec2.Code, rec2.Body.String())
	}
	if profile, _, _, _ := taskProfileRow(t, d, id); profile != "general" {
		t.Fatalf("非法口径改动了库：profile=%q", profile)
	}
	if n := serverSwitchAuditCount(t, d, id); n != 0 {
		t.Fatalf("被拒请求写了 %d 条审计", n)
	}
}

// TestTaskProfileSwitchPreviewBrokenSnapshot 坏快照的预览不 panic、不回退 Load：from 用库里的
// 档位、version 留空，diffs 含「快照读不出」。
func TestTaskProfileSwitchPreviewBrokenSnapshot(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	task := modeSwitchTask(t, s, "general")
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, id); err != nil {
		t.Fatalf("破坏快照: %v", err)
	}
	rec := putTaskProfileHTTP(t, h, token, id, "redteam", "standard", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("坏快照预览 = %d，want 400：%s", rec.Code, rec.Body.String())
	}
	resp := decodePreview(t, rec)
	if !resp.NeedConfirm {
		t.Fatal("need_confirm = false，want true")
	}
	if resp.From.Profile != "general" || resp.From.Version != "" {
		t.Fatalf("坏快照 from = %q/%q，want general/（空）", resp.From.Profile, resp.From.Version)
	}
	if !diffsContain(resp.Diffs, "快照读不出") {
		t.Fatalf("diffs 缺「快照读不出」：%v", resp.Diffs)
	}
	if profile, _, _, _ := taskProfileRow(t, d, id); profile != "general" {
		t.Fatalf("预览改动了库：%q", profile)
	}
}

// TestTaskProfileSwitchUnfrozenStarted409 运行过但未冻结范围的任务换到 redteam → 409，库不动。
func TestTaskProfileSwitchUnfrozenStarted409(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	task := modeSwitchTask(t, s, "general")
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.StampFirstRun(id, 0); err != nil {
		t.Fatalf("盖 first_run_at: %v", err)
	}
	rec := putTaskProfileHTTP(t, h, token, id, "redteam", "standard", boolPtr(true))
	if rec.Code != http.StatusConflict {
		t.Fatalf("未冻结换档 = %d，want 409：%s", rec.Code, rec.Body.String())
	}
	if profile, _, _, _ := taskProfileRow(t, d, id); profile != "general" {
		t.Fatalf("409 改动了库：profile=%q", profile)
	}
	if n := serverSwitchAuditCount(t, d, id); n != 0 {
		t.Fatalf("409 写了 %d 条审计", n)
	}
}

// TestTaskProfileSwitchSameTargetRepairsBrokenSnapshot 同档但快照坏：预览回 400 need_confirm，diffs 点明
// 「快照读不出」且不列档位差异（档位没变）；确认后 200 changed:true、repaired:true（不是「已在该档」），
// 审计一行，快照可解，档位 Runtime 能重新装出来；再确认一次回到 changed:false。
func TestTaskProfileSwitchSameTargetRepairsBrokenSnapshot(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	task := modeSwitchTask(t, s, "general")
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, id); err != nil {
		t.Fatalf("破坏快照: %v", err)
	}
	lastProfileRuntime.Delete(task.ID)

	rec := putTaskProfileHTTP(t, h, token, id, "general", "standard", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("同档坏快照预览 = %d，want 400：%s", rec.Code, rec.Body.String())
	}
	resp := decodePreview(t, rec)
	if !resp.NeedConfirm || resp.From.Profile != "general" || resp.To.Profile != "general" {
		t.Fatalf("预览 = %+v，want need_confirm 且 from/to 都是 general", resp)
	}
	if !diffsContain(resp.Diffs, "快照读不出") {
		t.Fatalf("diffs 缺「快照读不出」：%v", resp.Diffs)
	}
	if diffsContain(resp.Diffs, "→") {
		t.Fatalf("同档修复的 diffs 不应列档位差异（档位没变）：%v", resp.Diffs)
	}

	rec = putTaskProfileHTTP(t, h, token, id, "general", "standard", boolPtr(true))
	if rec.Code != http.StatusOK {
		t.Fatalf("同档坏快照确认 = %d，want 200：%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Changed  bool `json:"changed"`
		Repaired bool `json:"repaired"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v (%s)", err, rec.Body.String())
	}
	if !body.Changed || !body.Repaired {
		t.Fatalf("确认回包 = %s，want changed:true repaired:true", rec.Body.String())
	}
	if n := serverSwitchAuditCount(t, d, id); n != 1 {
		t.Fatalf("修复应写 1 条审计，got %d", n)
	}
	if notice := readSwitchNotice(t, d, id); notice != "" {
		t.Fatalf("同档修复不应写换档告知，got %q", notice)
	}
	if _, _, _, snap := taskProfileRow(t, d, id); db.ProfileVersionFromSnapshot([]byte(snap)) == "" {
		t.Fatalf("修复后快照应可解，got %s", snap)
	}
	rt, err := profileRuntimeForTask(d, task)
	if err != nil || rt == nil || rt.Key != "general" {
		t.Fatalf("修复后应能装出档位 Runtime：rt=%+v err=%v", rt, err)
	}

	rec = putTaskProfileHTTP(t, h, token, id, "general", "standard", boolPtr(true))
	if rec.Code != http.StatusOK || decodePreview(t, rec).Changed {
		t.Fatalf("修好之后再确认应是 changed:false：%d %s", rec.Code, rec.Body.String())
	}
	if n := serverSwitchAuditCount(t, d, id); n != 1 {
		t.Fatalf("修好之后的 no-op 不应再写审计，got %d 条", n)
	}
}

// TestTaskProfileDiffsMatrix taskProfileDiffs 纯函数矩阵（遗留 89/95）。
func TestTaskProfileDiffsMatrix(t *testing.T) {
	general := mustProfileDef(t, "general")
	src := mustProfileDef(t, "src")
	redteam := mustProfileDef(t, "redteam")

	t.Run("仅口径变化恰好一项", func(t *testing.T) {
		diffs := taskProfileDiffs(general, general, "standard", "no_refusal")
		if len(diffs) != 1 || diffs[0] != "执行口径：标准 → 不拒答" {
			t.Fatalf("diffs = %v，want [执行口径：标准 → 不拒答]", diffs)
		}
	})
	t.Run("general→src 列会变的几项，不含技能差异、尾块与另两张禁用表", func(t *testing.T) {
		diffs := taskProfileDiffs(general, src, "standard", "standard")
		// 通用档 2026-12-10 起放开：与 SRC 档的差别在低危闸、范围、只取证规则类与审批超时；
		// 两档都不禁技能，三张禁用表都不该出现在这份 diffs 里。
		for _, want := range []string{"低危闸", "范围外地址动作", "读失败动作", "提示词变体", "只取证规则类", "审批超时"} {
			if !diffsContain(diffs, want) {
				t.Fatalf("缺 %q：%v", want, diffs)
			}
		}
		for _, no := range []string{"提示词尾", "禁用工具", "禁用 MCP", "禁用技能"} {
			if diffsContain(diffs, no) {
				t.Fatalf("不该出现 %q：%v", no, diffs)
			}
		}
	})
	t.Run("src→general 不涉及技能差异，只取证规则类由开变关", func(t *testing.T) {
		diffs := taskProfileDiffs(src, general, "standard", "standard")
		if diffsContain(diffs, "禁用技能") {
			t.Fatalf("两档都不禁技能，不该列技能差异：%v", diffs)
		}
		if !slices.Contains(diffs, "只取证规则类：开 → 关") {
			t.Fatalf("src→general 应列出「只取证规则类：开 → 关」：%v", diffs)
		}
	})
	t.Run("general→redteam 列「禁用技能：新增 clown-src, fofa-src」", func(t *testing.T) {
		diffs := taskProfileDiffs(general, redteam, "standard", "standard")
		// 红队档是唯一有技能禁用项的档位（disabled_skills: [clown-src, fofa-src]），换档告知必须列出来。
		if !diffsContain(diffs, "禁用技能：新增 clown-src, fofa-src") {
			t.Fatalf("general→redteam 应列出「禁用技能：新增 clown-src, fofa-src」：%v", diffs)
		}
	})
	t.Run("只取证规则类的开与关要列出来", func(t *testing.T) {
		// 现在只有 SRC 档启用只取证规则类：换到它列「关 → 开」，从它换走列「开 → 关」。
		if diffs := taskProfileDiffs(general, src, "standard", "standard"); !slices.Contains(diffs, "只取证规则类：关 → 开") {
			t.Fatalf("general→src 应列出「只取证规则类：关 → 开」：%v", diffs)
		}
		// 旧快照读不出时以零值为基线：目标档开了就要显示「关 → 开」。
		if diffs := taskProfileDiffs(nil, src, "", "standard"); !slices.Contains(diffs, "只取证规则类：关 → 开") {
			t.Fatalf("零值基线→src 应列出「只取证规则类：关 → 开」：%v", diffs)
		}
		// 反向换档同理。
		if diffs := taskProfileDiffs(redteam, src, "standard", "standard"); !slices.Contains(diffs, "只取证规则类：关 → 开") {
			t.Fatalf("redteam→src 应列出「只取证规则类：关 → 开」：%v", diffs)
		}
	})
	t.Run("同档同口径为空", func(t *testing.T) {
		if diffs := taskProfileDiffs(src, src, "standard", "standard"); len(diffs) != 0 {
			t.Fatalf("diffs = %v，want 空", diffs)
		}
	})
	t.Run("from=nil 首行说明快照读不出", func(t *testing.T) {
		diffs := taskProfileDiffs(nil, src, "", "standard")
		if len(diffs) < 1 || !strings.Contains(diffs[0], "快照读不出") {
			t.Fatalf("diffs = %v，首行应含「快照读不出」", diffs)
		}
	})
	t.Run("general→redteam 列初始范围/禁用技能/禁用 MCP/提示词尾", func(t *testing.T) {
		diffs := taskProfileDiffs(general, redteam, "standard", "standard")
		for _, want := range []string{"初始范围", "禁用技能", "禁用 MCP", "提示词尾"} {
			if !diffsContain(diffs, want) {
				t.Fatalf("缺 %q：%v", want, diffs)
			}
		}
	})
}

// TestRunTakesSwitchNoticeOnce 告知只在每次真正启动时取一次，以拷贝进 runProfiles；planner/worker
// 经 execContextFor 拿到同一个带告知的指针；缓存对象不带告知；取完列清空。
func TestRunTakesSwitchNoticeOnce(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "src", "standard")
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := m.pg.SwitchTaskProfile(id, "redteam", "standard", "human"); err != nil {
		t.Fatalf("换档: %v", err)
	}

	e.Run(context.Background(), task)
	if !e.Started(task.ID) {
		t.Fatal("Run 未启动")
	}
	ctx := e.execContextFor(context.Background(), task.ID)
	pr := taskprofile.RuntimeFrom(ctx)
	if pr == nil || !strings.Contains(pr.SwitchNotice, "换到") {
		t.Fatalf("execContextFor 的 Runtime 未带告知: %+v", pr)
	}
	// planner 与 worker 经同一条 execContextFor ctx 派生，拿到同一指针。
	plannerCtx, err := taskAgentContext(ctx, m.pg, task, "planner", nil)
	if err != nil {
		t.Fatalf("taskAgentContext planner: %v", err)
	}
	if taskprofile.RuntimeFrom(plannerCtx) != pr {
		t.Fatal("planner 与 execContextFor 的 Runtime 不是同一指针")
	}
	wctx := intercept.WithTaskContext(ctx, task.ID, "work#1", func(db.Activity) {})
	if taskprofile.RuntimeFrom(wctx) != pr {
		t.Fatal("worker 与 execContextFor 的 Runtime 不是同一指针")
	}
	if cached, ok := lastProfileRuntime.Load(task.ID); !ok {
		t.Fatal("缓存里没有该任务")
	} else if cached.(*taskprofile.Runtime).SwitchNotice != "" {
		t.Fatalf("缓存对象被写入了告知（应是拷贝）：%q", cached.(*taskprofile.Runtime).SwitchNotice)
	}
	if notice := readSwitchNotice(t, m.pg, id); notice != "" {
		t.Fatalf("取用后告知列应清空，仍为 %q", notice)
	}

	// StopTask 后 runProfiles 清空，再换档一次并再 Run → 又一次取到，随后列再为空。
	e.StopTask(task.ID)
	lastProfileRuntime.Delete(task.ID)
	if _, err := m.pg.SwitchTaskProfile(id, "general", "standard", "human"); err != nil {
		t.Fatalf("第二次换档: %v", err)
	}
	e.Run(context.Background(), task)
	if !e.Started(task.ID) {
		t.Fatal("第二次 Run 未启动")
	}
	pr2 := taskprofile.RuntimeFrom(e.execContextFor(context.Background(), task.ID))
	if pr2 == nil || !strings.Contains(pr2.SwitchNotice, "换到") {
		t.Fatalf("第二次 Run 未取到告知: %+v", pr2)
	}
	if notice := readSwitchNotice(t, m.pg, id); notice != "" {
		t.Fatalf("第二次取用后告知列应清空，仍为 %q", notice)
	}
}

// TestFindingProvenanceUsesProfileKey findings.task_mode 记档位 key（profile=redteam 但 mode 列
// 被改成 standard 时仍取 redteam）。
func TestFindingProvenanceUsesProfileKey(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	if _, err := m.pg.Exec(`UPDATE tasks SET mode='standard' WHERE id=$1`, task.ID); err != nil {
		t.Fatalf("改 mode 列: %v", err)
	}
	s := failOpenServer(m, e)
	_, mode, _ := s.findingProvenanceFor(task, nil)
	if mode != "redteam" {
		t.Fatalf("task_mode = %q，want redteam（记档位 key）", mode)
	}
}

// TestTaskLLMResolutionReportsProfileUnavailable 坏快照下 GET .../llm/resolution 200，三个 role
// available=false、reason 含「档位快照读不到」。
func TestTaskLLMResolutionReportsProfileUnavailable(t *testing.T) {
	s, d, h, token := profileAPITestServer(t)
	task := modeSwitchTask(t, s, "redteam")
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, id); err != nil {
		t.Fatalf("破坏快照: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/llm/resolution", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("resolution = %d，want 200：%s", rec.Code, rec.Body.String())
	}
	var roles map[string]taskLLMResolution
	if err := json.Unmarshal(rec.Body.Bytes(), &roles); err != nil {
		t.Fatalf("decode roles: %v", err)
	}
	for _, role := range []string{"mainagent", "planner", "worker"} {
		r, ok := roles[role]
		if !ok {
			t.Fatalf("缺 role %q：%v", role, roles)
		}
		if r.Available {
			t.Fatalf("%s available = true，want false", role)
		}
		if !strings.Contains(r.Reason, "档位快照读不到") {
			t.Fatalf("%s reason = %q，应含「档位快照读不到」", role, r.Reason)
		}
	}
}

// TestEngineRunRefusesBrokenSnapshotNoFallback 快照坏且无缓存 → Run 不启动、无 runtime、
// ProfileStartBlocked 为真、库里 profile 仍是 redteam（不回退通用档）。
func TestEngineRunRefusesBrokenSnapshotNoFallback(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	if _, err := m.pg.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatalf("破坏快照: %v", err)
	}
	lastProfileRuntime.Delete(task.ID)

	e.Run(context.Background(), task)

	if e.Started(task.ID) {
		t.Fatal("快照读不到的任务仍被启动")
	}
	e.runtimeMu.Lock()
	_, registered := e.runtimes[task.ID]
	e.runtimeMu.Unlock()
	if registered {
		t.Fatal("快照读不到的任务仍注册了 goroutine 组")
	}
	if !e.ProfileStartBlocked(task.ID) {
		t.Fatal("拒绝启动未标记 ProfileStartBlocked")
	}
	if profile, _, _, _ := taskProfileRow(t, m.pg, mustParseTaskID(t, task.ID)); profile != "redteam" {
		t.Fatalf("库里 profile = %q，want redteam（不回退通用档）", profile)
	}
}

// ---- 安全复核修复（任务 15 收尾）----

// TestProfileSwitchStoresFreshRunRuntime 钉住「换档后本次运行的 Runtime 必须换成新档」：
// applyProfileRuntimeSwitch 不能只 Delete runProfiles 就了事。删掉之后 withCachedProfileRuntime
// 的优先级 ① 永远不命中，worker/planner 的 ctx 只能靠 ②/③ 决定，而 ② 比对的是 Key/Version
// ——同一档位换口径（Key/Version 都不变）时 ② 会把手上那份旧指针原样留下，换档等于没发生。
func TestProfileSwitchStoresFreshRunRuntime(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "general", "standard")
	if _, err := profileRuntimeForTask(m.pg, task); err != nil {
		t.Fatalf("预热 general 缓存: %v", err)
	}
	_ = e.execContextFor(context.Background(), task.ID)
	e.Run(context.Background(), task)
	if !e.Started(task.ID) {
		t.Fatal("前置不成立：任务应已启动")
	}
	e.runtimeMu.Lock()
	loopCtx := e.runtimes[task.ID].ctx
	e.runtimeMu.Unlock()
	if rt := taskprofile.RuntimeFrom(loopCtx); rt == nil || rt.Key != "general" {
		t.Fatalf("前置不成立：loop ctx 上应是 general，got %+v", rt)
	}

	id, _ := strconv.ParseInt(task.ID, 10, 64)
	// 换到 src（Key 变、Version 不变）：已启动的任务必须把「本次运行的 Runtime」换成新档。
	if _, err := m.pg.SwitchTaskProfile(id, "src", "standard", "human"); err != nil {
		t.Fatalf("换档: %v", err)
	}
	s := failOpenServer(m, e)
	s.applyProfileRuntimeSwitch(id)

	runRT, ok := e.runProfiles.Load(task.ID)
	if !ok {
		t.Fatal("换档后 runProfiles 里没有该任务（被整个删掉了，本次运行拿不到新档）")
	}
	if got := runRT.(*taskprofile.Runtime); got.Key != "src" {
		t.Fatalf("runProfiles 里是 %q，want src", got.Key)
	}
	// 真实的 planner/worker 入口：execContextFor 必须交出 src。
	if rt := taskprofile.RuntimeFrom(e.execContextFor(loopCtx, task.ID)); rt == nil || rt.Key != "src" {
		t.Fatalf("换档后 worker ctx 的 Runtime = %+v，want src", rt)
	}
}

// TestProfileSwitchOverridesStaleExecRuntime 钉住复核问题 1 的核心：execCtx 被 Pause 取消后，
// worker 下一轮以 loop ctx（装着启动那一刻的旧档 Runtime）为父重建执行上下文，旧指针会顺着
// 父 ctx 继承下来。同一档位换执行口径（Key/Version 都不变）时，绝对不许把那份旧指针继续交出去
// ——否则「规则类立即生效」在这条链上完全失效，而范围闸门每次读库已经是新口径，出现两套判据。
func TestProfileSwitchOverridesStaleExecRuntime(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "general", "standard")
	_ = e.execContextFor(context.Background(), task.ID)
	e.Run(context.Background(), task)
	e.runtimeMu.Lock()
	loopCtx := e.runtimes[task.ID].ctx
	e.runtimeMu.Unlock()
	if rt := taskprofile.RuntimeFrom(loopCtx); rt == nil || rt.Stance != "standard" {
		t.Fatalf("前置不成立：loop ctx 上应是 general/standard，got %+v", rt)
	}
	// 暂停取消 execCtx：下一轮 execContextFor 会以 loop ctx 为父重建（继承旧 Runtime）。
	e.Pause(task.ID, agent.AbortPausedByUser)

	id, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := m.pg.SwitchTaskProfile(id, "general", "no_refusal", "human"); err != nil {
		t.Fatalf("换口径: %v", err)
	}
	e.Resume(task)
	s := failOpenServer(m, e)
	s.applyProfileRuntimeSwitch(id)

	if cached, ok := lastProfileRuntime.Load(task.ID); !ok || cached.(*taskprofile.Runtime).Stance != "no_refusal" {
		t.Fatalf("前置不成立：缓存里应是新口径，got %+v ok=%v", cached, ok)
	}
	got := taskprofile.RuntimeFrom(e.execContextFor(loopCtx, task.ID))
	if got == nil {
		t.Fatal("重建后的执行上下文没有 Runtime")
	}
	if got.Stance != "no_refusal" {
		t.Fatalf("换口径后 worker ctx 仍按旧口径 %q 跑（缓存已是 no_refusal）", got.Stance)
	}
}

// TestProfileSwitchRebuildFailureParksTask 复核问题 3：换到更严的档（general→redteam）后按库
// 重建 Runtime 失败（快照坏掉）时，不许只记一行日志就 return —— 任务必须被停掉，落成与启动
// 判点同一形态的持久暂停，否则这一轮 worker 继续用 ctx 上那份更宽的 general Runtime 跑
// （比红队档多放行 fofa-src 与 burp/fofa/snoweyes），与「换到更严的档
// 不会变宽」相反。
func TestProfileSwitchRebuildFailureParksTask(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "general", "standard")
	if _, err := profileRuntimeForTask(m.pg, task); err != nil {
		t.Fatalf("预热 general 缓存: %v", err)
	}
	_ = e.execContextFor(context.Background(), task.ID)
	e.Run(context.Background(), task)
	if !e.Started(task.ID) {
		t.Fatal("前置不成立：任务应已启动")
	}

	id, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := m.pg.Exec(`UPDATE tasks SET profile='redteam', profile_snapshot='{}'::jsonb WHERE id=$1`, id); err != nil {
		t.Fatalf("破坏快照: %v", err)
	}
	s := failOpenServer(m, e)
	s.applyProfileRuntimeSwitch(id)

	if _, ok := lastProfileRuntime.Load(task.ID); ok {
		t.Fatal("重建失败后缓存里不该还有旧档（先删了、不回写旧档）")
	}
	if _, ok := e.runProfiles.Load(task.ID); ok {
		t.Fatal("重建失败后 runProfiles 里不该还有旧档副本")
	}
	// 任务必须被停掉：内存屏障 + 引擎判点标记 + 持久暂停原因三件齐。
	if !e.IsPaused(task.ID) {
		t.Fatal("重建失败后任务仍在跑（未装暂停屏障）")
	}
	if !e.ProfileStartBlocked(task.ID) {
		t.Fatal("重建失败后未标记 ProfileStartBlocked")
	}
	lifecycle := task.lifecycleSnapshot()
	if !lifecycle.Paused || lifecycle.PauseReason != "paused_by_profile_gate" {
		t.Fatalf("重建失败后未落持久暂停：paused=%v reason=%q，want true/paused_by_profile_gate",
			lifecycle.Paused, lifecycle.PauseReason)
	}
	// 冻结列/build 之外：库里档位保持 redteam（不许被改回去）。
	if profile, _, _, _ := taskProfileRow(t, m.pg, id); profile != "redteam" {
		t.Fatalf("库里 profile = %q，want redteam", profile)
	}
}
