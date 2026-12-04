package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// 结构化复现的接口与 Agent 工具（真库，隔离库由 artex-wf.py 指定）。
//
// 约定：人工走接口、Agent 走工具与 report_finding；人工版本 Agent 不能覆盖；
// 引用不合法整体拒绝；请求 / 响应原文入库前脱敏。

type reproServerFixture struct {
	*replayFixture
	findingID int64
	trafficID string
	replayID  int64
	path      string
}

func newReproServerFixture(t *testing.T) *reproServerFixture {
	t.Helper()
	f := &reproServerFixture{replayFixture: newReplayFixture(t), trafficID: "t-srv-repro-1"}
	ctx := t.Context()
	taskID := f.task("")
	var expID int64
	if err := f.d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	recorded, err := f.d.Exploration(expID).RecordFinding(ctx, db.RecordFindingInput{TaskID: taskID, ExplorationID: expID, Summary: "repro fixture", Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	bindReproSnapshot(t, f.d, recorded.FindingID, f.trafficID)
	replay, err := f.d.CreateReplay(ctx, db.ReplayRecord{TaskID: strconv.FormatInt(taskID, 10), Method: "POST", URL: "https://app.example.test/login",
		ReqHeaders: map[string]string{}, RespHeaders: map[string]string{}, Status: 200})
	if err != nil {
		t.Fatal(err)
	}
	f.findingID, f.replayID = recorded.FindingID, replay.ID
	f.path = fmt.Sprintf("/api/exploration/findings/%d/reproduction", f.findingID)
	return f
}

func bindReproSnapshot(t *testing.T, d *db.DB, findingID int64, trafficID string) {
	t.Helper()
	snap := db.TrafficEvidenceSnapshot{SourceTrafficID: trafficID, CapturedAt: 1, URL: "https://app.example.test/login", Method: "POST", Status: 200,
		ReqHash: strings.Repeat("a", 64), RespHash: strings.Repeat("b", 64), ReqLen: 1, RespLen: 1}
	snap.ID = db.TrafficSnapshotID(snap)
	err := d.WithEvidenceTx(t.Context(), func(tx *sql.Tx) error {
		if err := db.InsertEvidenceSnapshotTx(tx, snap); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position) VALUES($1,$2,'proof','fixture',0)`, findingID, snap.ID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (f *reproServerFixture) validBody() string {
	return `{"entry_point":"https://app.example.test/me?token=abc","prerequisites":["普通账号"],"steps":[{"traffic_id":"` + f.trafficID +
		`","replay_id":` + strconv.FormatInt(f.replayID, 10) +
		`,"request":"POST /x HTTP/1.1\r\nCookie: sid=secret\r\n\r\n","response":"HTTP/1.1 200 OK\r\n\r\n{\"password\":\"leaked\"}","expected":"200","proves":"越权"}]}`
}

func TestFindingReproductionEndpoints(t *testing.T) {
	f := newReproServerFixture(t)

	if rec := f.do("GET", f.path, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("还没有复现时应 404，got %d %s", rec.Code, rec.Body.String())
	}
	rec := f.do("PUT", f.path, f.validBody())
	if rec.Code != http.StatusOK {
		t.Fatalf("人工保存应 200，got %d %s", rec.Code, rec.Body.String())
	}
	var saved db.FindingReproduction
	if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Source != db.ReproductionSourceManual || saved.FindingID != f.findingID || len(saved.Steps) != 1 {
		t.Fatalf("接口保存应记来源 manual：%+v", saved)
	}
	step := saved.Steps[0]
	if want := "POST /x HTTP/1.1\r\nCookie: [REDACTED]\r\n\r\n"; step.Request != want {
		t.Fatalf("请求原文应脱敏：\n got %q\nwant %q", step.Request, want)
	}
	if step.Response != "HTTP/1.1 200 OK\r\n\r\n{\"password\":\"leaked\"}" {
		t.Fatalf("响应正文不动：%q", step.Response)
	}
	if saved.EntryPoint != "https://app.example.test/me?token=%5BREDACTED%5D" {
		t.Fatalf("入口点应脱敏：%q", saved.EntryPoint)
	}
	if step.Traffic == nil || step.Traffic.BindingID <= 0 || step.Replay == nil || step.Replay.ID != f.replayID {
		t.Fatalf("读接口应带引用摘要：%+v", step)
	}

	// 引用未绑定的流量：整体拒绝，原有内容不变。
	rec = f.do("PUT", f.path, `{"steps":[{"traffic_id":"t-not-bound","proves":"p"}]}`)
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "未绑定") {
		t.Fatalf("引用未绑定流量应 422 并说明原因，got %d %s", rec.Code, rec.Body.String())
	}
	rec = f.do("PUT", f.path, fmt.Sprintf(`{"steps":[{"replay_id":%d,"proves":"p"}]}`, f.replayID+100000))
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "不属于本任务") {
		t.Fatalf("引用别的任务的留档应 422，got %d %s", rec.Code, rec.Body.String())
	}
	if rec = f.do("PUT", f.path, `{"steps":[]}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("没有步骤应 422，got %d %s", rec.Code, rec.Body.String())
	}
	if rec = f.do("PUT", f.path, `{"steps":`); rec.Code != http.StatusBadRequest {
		t.Fatalf("坏 JSON 应 400，got %d", rec.Code)
	}
	rec = f.do("GET", f.path, "")
	var current db.FindingReproduction
	if err := json.Unmarshal(rec.Body.Bytes(), &current); err != nil || rec.Code != http.StatusOK || len(current.Steps) != 1 || current.Steps[0].Proves != "越权" {
		t.Fatalf("被拒绝的写入不应改动已有内容：%d %+v %v", rec.Code, current, err)
	}

	if rec = f.do("DELETE", f.path, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("删除应 204，got %d %s", rec.Code, rec.Body.String())
	}
	if rec = f.do("GET", f.path, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("删除后应 404，got %d", rec.Code)
	}
	if rec = f.do("DELETE", f.path, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("重复删除应仍是 204，got %d", rec.Code)
	}

	// 不存在 / 非法的漏洞编号。
	missing := "/api/exploration/findings/1073741824/reproduction"
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		if rec = f.do(method, missing, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("%s 不存在的漏洞应 404，got %d", method, rec.Code)
		}
	}
	if rec = f.do("GET", "/api/exploration/findings/abc/reproduction", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法编号应 400，got %d", rec.Code)
	}
	anonymous := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(anonymous, httptest.NewRequest("GET", f.path, nil))
	if anonymous.Code != http.StatusUnauthorized {
		t.Fatalf("不带登录凭据应拒绝，got %d", anonymous.Code)
	}
}

func TestToolSetFindingReproduction(t *testing.T) {
	f := newReproServerFixture(t)
	tool := f.s.toolSetFindingReproduction()
	id := strconv.FormatInt(f.findingID, 10)
	args := json.RawMessage(`{"finding_id":"` + id + `","reproduction":{"steps":[{"request":"GET /x HTTP/1.1\r\nAuthorization: Bearer t\r\n\r\n","proves":"p"}]}}`)

	// 带任务上下文、而任务没装载（本夹具的 Manager 不装载任务，拿到的是「任务不存在」）：拒绝且不写库。
	// 「别的任务读不到这个漏洞」这条规则由 agentFindingTrafficAccess 的既有用例覆盖，这里只验拒绝后没有落库。
	other := agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: f.task("")})
	res, err := tool.Call(other, args, nil)
	if err != nil || !res.IsError {
		t.Fatalf("未装载的任务上下文不应能写：%v %s", err, res.Flatten())
	}
	if got, _ := f.d.GetFindingReproduction(t.Context(), f.findingID); got != nil {
		t.Fatalf("被拒绝的调用不应写库：%+v", got)
	}

	// 平台上下文：可写，来源 agent，请求原文脱敏。
	res, err = tool.Call(t.Context(), args, nil)
	if err != nil || res.IsError {
		t.Fatalf("应保存成功：%v %s", err, res.Flatten())
	}
	saved, err := f.d.GetFindingReproduction(t.Context(), f.findingID)
	if err != nil || saved == nil || saved.Source != db.ReproductionSourceAgent || saved.Steps[0].Request != "GET /x HTTP/1.1\r\nAuthorization: [REDACTED]\r\n\r\n" {
		t.Fatalf("Agent 保存结果不对：err=%v got=%+v", err, saved)
	}

	// 人工版本之后 Agent 不能覆盖。
	if rec := f.do("PUT", f.path, f.validBody()); rec.Code != http.StatusOK {
		t.Fatalf("人工保存应 200，got %d %s", rec.Code, rec.Body.String())
	}
	res, err = tool.Call(t.Context(), args, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "人工编辑") {
		t.Fatalf("人工版本不应被 Agent 覆盖：%v %s", err, res.Flatten())
	}
	if saved, err = f.d.GetFindingReproduction(t.Context(), f.findingID); err != nil || saved.Source != db.ReproductionSourceManual {
		t.Fatalf("人工版本应保持：%v %+v", err, saved)
	}

	// 参数问题：说明原因，不写库。
	for _, bad := range []string{
		`{"finding_id":"` + id + `","reproduction":{"steps":[]}}`,
		`{"finding_id":"` + id + `","reproduction":"x"}`,
		`{"finding_id":"not-a-number","reproduction":{"steps":[{"proves":"p"}]}}`,
		`not json`,
	} {
		if res, err = tool.Call(t.Context(), json.RawMessage(bad), nil); err != nil || !res.IsError {
			t.Fatalf("参数 %s 应报错：%v %s", bad, err, res.Flatten())
		}
	}
	// 工具契约：两个必填参数，reproduction 与 report_finding 用同一份定义。
	schema := tool.InputSchema()
	if props, _ := schema["properties"].(map[string]any); props["finding_id"] == nil || props["reproduction"] == nil {
		t.Fatalf("工具 schema：%v", schema)
	}
	if req, _ := schema["required"].([]any); len(req) != 2 {
		t.Fatalf("finding_id 与 reproduction 都应必填：%v", schema["required"])
	}
	if a, _ := json.Marshal(tool.InputSchema()); !strings.Contains(string(a), `"proves"`) || !strings.Contains(string(a), `"traffic_id"`) {
		t.Fatalf("工具 schema 应包含步骤字段：%s", a)
	}
}

// 任务上下文下的读写边界（装载了任务的完整实例）：自己的任务可写，无关任务读不到，继承来的漏洞只读。
func TestFindingReproductionTaskScope(t *testing.T) {
	s, recorded, request := trafficEvidenceServer(t)
	ctx := t.Context()
	tool := s.toolSetFindingReproduction()
	finding, err := s.m.pg.GetFinding(recorded.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil {
		t.Fatalf("漏洞应属于一个任务：%v %v", finding, err)
	}
	id := strconv.FormatInt(recorded.FindingID, 10)
	args := json.RawMessage(`{"finding_id":"` + id + `","reproduction":{"steps":[{"proves":"p"}]}}`)
	call := func(ctx context.Context) string {
		t.Helper()
		res, err := tool.Call(ctx, args, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	own := agent.WithRunInfo(ctx, agent.RunInfo{TaskID: *finding.TaskID})
	if out := call(own); strings.Contains(out, "只读") || strings.Contains(out, "不可读取") {
		t.Fatalf("自己的任务里应可写：%s", out)
	}
	if got, _ := s.m.pg.GetFindingReproduction(ctx, recorded.FindingID); got == nil || got.Source != db.ReproductionSourceAgent {
		t.Fatalf("自己的任务里写入应生效：%+v", got)
	}

	child, err := s.m.CreateTaskWithOptions("inherited reproduction", "fixture", db.TaskCreateOptions{SourceTaskIDs: []int64{*finding.TaskID}})
	if err != nil {
		t.Fatal(err)
	}
	childID, _ := strconv.ParseInt(child.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(childID) })
	if out := call(agent.WithRunInfo(ctx, agent.RunInfo{TaskID: childID})); !strings.Contains(out, "只读") {
		t.Fatalf("继承来的漏洞应只读：%s", out)
	}
	if rec := request("PUT", fmt.Sprintf("/api/exploration/findings/%d/reproduction?context_task=%d", recorded.FindingID, childID), `{"steps":[{"proves":"p"}]}`); rec.Code != http.StatusForbidden {
		t.Fatalf("继承任务里经接口写应 403，got %d %s", rec.Code, rec.Body.String())
	}
	if rec := request("GET", fmt.Sprintf("/api/exploration/findings/%d/reproduction?context_task=%d", recorded.FindingID, childID), ""); rec.Code != http.StatusOK {
		t.Fatalf("继承任务里应可读，got %d %s", rec.Code, rec.Body.String())
	}

	stranger, err := s.m.CreateTask("unrelated reproduction", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	strangerID, _ := strconv.ParseInt(stranger.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(strangerID) })
	if out := call(agent.WithRunInfo(ctx, agent.RunInfo{TaskID: strangerID})); !strings.Contains(out, "不可读取") {
		t.Fatalf("无关任务不应读到这个漏洞：%s", out)
	}
	if rec := request("PUT", fmt.Sprintf("/api/exploration/findings/%d/reproduction?context_task=%d", recorded.FindingID, strangerID), `{"steps":[{"proves":"p"}]}`); rec.Code != http.StatusNotFound {
		t.Fatalf("无关任务里经接口写应 404，got %d %s", rec.Code, rec.Body.String())
	}
}

func TestSeedFindingReproductionTools(t *testing.T) {
	f := newReplayFixture(t)
	const key = "test_seed_reproduction_tool"
	const flag = "test_finding_reproduction_seed_flag"
	agents := json.RawMessage(`["worker"]`)
	schema := json.RawMessage(`{"type":"object","properties":{"summary":{"type":"string"}},"required":["summary"]}`)
	t.Cleanup(func() {
		_, _ = f.d.Exec(`DELETE FROM tools WHERE key=$1`, key)
		_, _ = f.d.Exec(`DELETE FROM settings WHERE key=$1`, flag)
	})
	if err := f.d.SeedTool(key, "用户改过的说明", schema, agents); err != nil {
		t.Fatal(err)
	}
	f.s.upsertToolProperty(key, "reproduction", agent.ReproductionSchema(), flag)
	row, err := f.d.GetTool(key)
	if err != nil || row == nil {
		t.Fatalf("工具行应还在：%v %v", row, err)
	}
	var got map[string]any
	if err := json.Unmarshal(row.Schema, &got); err != nil {
		t.Fatal(err)
	}
	props, _ := got["properties"].(map[string]any)
	if _, ok := props["reproduction"].(map[string]any); !ok || props["summary"] == nil {
		t.Fatalf("应只补 reproduction、保留原参数：%v", got)
	}
	if len(got["required"].([]any)) != 1 || row.Description != "用户改过的说明" || len(row.Agents) != 1 {
		t.Fatalf("不应动必填项 / 说明 / 绑定：%+v", row)
	}
	// 第二次：标记已置，不再写库。
	if _, err := f.d.Exec(`UPDATE tools SET description='再次修改' WHERE key=$1`, key); err != nil {
		t.Fatal(err)
	}
	f.s.upsertToolProperty(key, "reproduction", map[string]any{"type": "string"}, flag)
	if row, err = f.d.GetTool(key); err != nil || row.Description != "再次修改" {
		t.Fatalf("一次性标记生效后不应再改：%v %v", row, err)
	}
	if v, _, _ := f.d.GetSetting(flag); v != "true" {
		t.Fatalf("应置一次性标记，got %q", v)
	}
	// 没有这个工具（或被用户删了）：只置标记，不报错。
	f.s.upsertToolProperty("test_seed_reproduction_missing", "reproduction", nil, flag+"_missing")
	if v, _, _ := f.d.GetSetting(flag + "_missing"); v != "true" {
		t.Fatal("工具不存在时也应置标记，否则每次启动都白查一遍")
	}
	t.Cleanup(func() { _, _ = f.d.Exec(`DELETE FROM settings WHERE key=$1`, flag+"_missing") })
}
