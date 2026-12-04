package server

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func coverageMatrixCall(t *testing.T, s *Server, taskID int64) (int, coverageMatrixResponse) {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/tasks/"+strconv.FormatInt(taskID, 10)+"/coverage-matrix", nil)
	req.SetPathValue("id", strconv.FormatInt(taskID, 10)) // 直接调 handler，路径变量要自己设（平时由 mux 填）
	s.taskCoverageMatrix(w, req)
	var out coverageMatrixResponse
	if w.Code == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("响应不是这个接口的 JSON：%v (%s)", err, w.Body.String())
		}
	}
	return w.Code, out
}

// 覆盖矩阵接口：任务不存在 404；正常返回全量矩阵 + 维度目录 + 最近的终态反思（列表都不是 null）；
// 资产覆盖度关着时 enabled=false、矩阵为空，但反思照给。
func TestTaskCoverageMatrixAPI(t *testing.T) {
	m, task, id := newIdleTask(t, "coverage matrix api")
	m.tasks[task.ID] = task // 与其他引擎用例一样：把任务登记进管理器的内存表，接口才找得到
	s := &Server{m: m}

	if code, _ := coverageMatrixCall(t, s, 999999999); code != 404 {
		t.Fatalf("任务不存在应 404，实际 %d", code)
	}

	code, out := coverageMatrixCall(t, s, id)
	if code != 200 || !out.Enabled {
		t.Fatalf("应 200 且 enabled：%d %+v", code, out)
	}
	if len(out.Dimensions) != 12 || out.Dimensions[0].ID != "authz" || out.Dimensions[0].Label != "越权" {
		t.Fatalf("维度目录应是 11 个加未分类、越权在前：%+v", out.Dimensions)
	}
	if out.Cells == nil || out.ByDimension == nil || out.TopGaps == nil || out.Reflections == nil || out.Assets != 0 {
		t.Fatalf("空任务：零计数、各列表为空但不是 null：%+v", out.CoverageMatrix)
	}
	if out.Note == "" {
		t.Fatal("应带一句说明（未测不等于有漏洞）")
	}

	assets := m.Assets()
	assetID, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "cov-matrix-api-" + task.ID + ".test", TaskID: id})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{assetID}) })
	done, err := task.Store.AddIntent(map[string]any{"summary": "验证水平越权"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentState(done, "done"); err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentReflection(t.Context(), done, db.IntentReflection{Dimension: "authz", Lesson: "完成且有产出。"}); err != nil {
		t.Fatal(err)
	}
	code, out = coverageMatrixCall(t, s, id)
	// JSON 里的数字解出来是 float64。
	if code != 200 || out.Assets != 1 || out.Tested != 1 || len(out.Reflections) != 1 || out.Reflections[0]["intent_id"] != float64(done) {
		t.Fatalf("应带出 1 个已测资产与 1 条反思：code=%d assets=%d tested=%d reflections=%v", code, out.Assets, out.Tested, out.Reflections)
	}
	if len(out.Cells) != 12 || len(out.TopGaps) != 8 {
		t.Fatalf("一个根域名资产：12 个格子（每个维度一个）、缺口最多 8 个：cells=%d gaps=%d", len(out.Cells), len(out.TopGaps))
	}
	var authz agent.CoverageDimensionSummary
	for _, row := range out.ByDimension {
		if row.Dimension == "authz" {
			authz = row
		}
	}
	// 这条意图 done 但没有 yields 边：按规则算 zero_yield（跑过、没产出）。
	if authz.ZeroYield != 1 || authz.Untested != 0 {
		t.Fatalf("越权维度应是 1 个零产出（done 但没有产出边）：%+v", authz)
	}

	off := false
	closed, err := m.CreateTaskWithOptions("coverage matrix off", "goal", db.TaskCreateOptions{CoverageEnabled: &off})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(closed.ID, DeleteTaskOptions{}) })
	m.tasks[closed.ID] = closed
	closedID, _ := strconv.ParseInt(closed.ID, 10, 64)
	// 关着的任务里也放一个范围资产：开关关着时连取数都不该做，矩阵必须是空的。
	closedAsset, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "cov-matrix-off-" + closed.ID + ".test", TaskID: closedID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{closedAsset}) })
	code, out = coverageMatrixCall(t, s, closedID)
	if code != 200 || out.Enabled || out.Assets != 0 || len(out.Cells) != 0 || out.Note != "" || len(out.Dimensions) != 12 {
		t.Fatalf("关着时 enabled=false、矩阵为空（有资产也不算）、不带说明、维度目录照给：%d %+v", code, out)
	}
}
