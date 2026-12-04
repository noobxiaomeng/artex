package db

import (
	"encoding/json"
	"fmt"
	"testing"
)

// matrixFixture 是覆盖率矩阵取数要用的最小现场：一个任务、两个在范围内的根域名资产、
// 一个范围外的资产与一条范围外的意图（另一个任务建的）。
type matrixFixture struct {
	d      *DB
	task   *Task
	exp    *ExplorationStore
	assets *AssetStore
	in     [2]int64
	out    int64
}

func newMatrixFixture(t *testing.T) *matrixFixture {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("coverage matrix", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	fx := &matrixFixture{d: d, task: task, exp: d.Exploration(task.ExplorationID), assets: d.Assets()}
	other, err := d.CreateTask("coverage matrix other", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(other.ID) })
	for i := range fx.in {
		if fx.in[i], err = fx.assets.UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("m%d-in%d.test", task.ID, i), TaskID: task.ID}); err != nil {
			t.Fatal(err)
		}
	}
	if fx.out, err = fx.assets.UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("m%d-out.test", task.ID), TaskID: other.ID}); err != nil {
		t.Fatal(err)
	}
	// 另一个任务里也放一条意图：取意图 / 漏洞时只能拿到当前任务的。
	if _, err := d.Exploration(other.ExplorationID).AddIntent(map[string]any{"summary": "other task intent"}, 5, []int64{fx.out}, "planner"); err != nil {
		t.Fatal(err)
	}
	ids := []int64{fx.in[0], fx.in[1], fx.out}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE id = ANY($1::bigint[])`, int64ArrayLiteral(ids))
	})
	return fx
}

// int64ArrayLiteral 把 id 列表写成 PostgreSQL 数组字面量。
func int64ArrayLiteral(ids []int64) string {
	raw, _ := json.Marshal(ids)
	return string(raw)
}

// 范围资产：范围内的都在、范围外的不在；带 tested 标记（被事实锚定的算已测）。
func TestScopeAssetsWithSources(t *testing.T) {
	fx := newMatrixFixture(t)
	rows, err := fx.assets.ScopeAssetsWithSources(fx.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].ID != fx.in[0] || rows[1].ID != fx.in[1] {
		t.Fatalf("应只返回范围内的两个资产：%+v", rows)
	}
	if rows[0].Type != "root_domain" || rows[0].Label == "" || rows[0].Tested || rows[1].Tested {
		t.Fatalf("两个资产都应是未测的根域名、带标签：%+v", rows)
	}
	if _, err := fx.exp.AddNode(KindFact, map[string]any{"summary": "fact"}, 0, "confirmed", "worker-1", []int64{fx.in[1]}); err != nil {
		t.Fatal(err)
	}
	rows, err = fx.assets.ScopeAssetsWithSources(fx.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Tested || !rows[1].Tested {
		t.Fatalf("被事实锚定的那个资产应是已测：%+v", rows)
	}
	if _, err := fx.d.Exec(`UPDATE tasks SET coverage_enabled=false WHERE id=$1`, fx.task.ID); err != nil {
		t.Fatal(err)
	}
	if rows, err = fx.assets.ScopeAssetsWithSources(fx.task.ID); err != nil || len(rows) != 2 {
		t.Fatalf("取数本身不看开关（关着时由调用方不取）：%+v err=%v", rows, err)
	}
}

// 意图：当前任务的、没被删除的；带锚定的资产与 yields 边数；payload 原样带回。
func TestCoverageIntentsForTask(t *testing.T) {
	fx := newMatrixFixture(t)
	open, err := fx.exp.AddIntent(map[string]any{"summary": "open one"}, 5, []int64{fx.in[1], fx.in[0]}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	done, err := fx.exp.AddIntent(map[string]any{"summary": "done one", "priority": 7}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	gone, err := fx.exp.AddIntent(map[string]any{"summary": "deleted one"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.exp.SetIntentState(done, "done"); err != nil {
		t.Fatal(err)
	}
	if err := fx.exp.SetIntentState(gone, "deleted"); err != nil {
		t.Fatal(err)
	}
	fact, err := fx.exp.AddNode(KindFact, map[string]any{"summary": "fact"}, 0, "confirmed", "worker-1", []int64{fx.in[1]})
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.exp.Link(done, RelYields, fact); err != nil {
		t.Fatal(err)
	}
	rows, err := fx.exp.CoverageIntentsForTask(fx.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].ID != open || rows[1].ID != done {
		t.Fatalf("应返回两条没删除的意图（按 id 升序）：%+v", rows)
	}
	if rows[0].State != "open" || len(rows[0].AssetIDs) != 2 || rows[0].AssetIDs[0] != fx.in[0] || rows[0].AssetIDs[1] != fx.in[1] || rows[0].Yields != 0 {
		t.Fatalf("第一条：open、锚定两个范围资产（按 id 升序，与挂上去的顺序无关）、没有 yields：%+v", rows[0])
	}
	if rows[1].State != "done" || len(rows[1].AssetIDs) != 0 || rows[1].Yields != 1 {
		t.Fatalf("第二条：done、没有锚、一条 yields：%+v", rows[1])
	}
	var payload map[string]any
	if err := json.Unmarshal(rows[1].Payload, &payload); err != nil || payload["summary"] != "done one" || payload["priority"] != float64(7) {
		t.Fatalf("payload 应原样带回：%s err=%v", rows[1].Payload, err)
	}
}

// 一条意图的累计产出：从它出发的 yields 边数；别的意图的产出不算进来。
func TestIntentYieldCount(t *testing.T) {
	fx := newMatrixFixture(t)
	idle, err := fx.exp.AddIntent(map[string]any{"summary": "idle"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	source, err := fx.exp.AddIntent(map[string]any{"summary": "source"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		fact, err := fx.exp.AddNode(KindFact, map[string]any{"summary": "fact"}, 0, "confirmed", "worker-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := fx.exp.Link(source, RelYields, fact); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := fx.exp.IntentYieldCount(source); err != nil || n != 2 {
		t.Fatalf("两条 yields 边：n=%d err=%v", n, err)
	}
	if n, err := fx.exp.IntentYieldCount(idle); err != nil || n != 0 {
		t.Fatalf("别的意图的产出不算：n=%d err=%v", n, err)
	}
}

// 漏洞：当前任务的，带解析好的资产 id；资产 id 不是合法 JSON 时按没有资产处理。
func TestCoverageFindingsForTask(t *testing.T) {
	fx := newMatrixFixture(t)
	t.Cleanup(func() { _, _ = fx.d.Exec(`DELETE FROM findings WHERE task_id=$1`, fx.task.ID) })
	other, err := fx.d.CreateTask("coverage findings other", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fx.d.DeleteTask(other.ID) })
	for _, row := range []struct {
		task int64
		ids  string
	}{
		{fx.task.ID, fmt.Sprintf(`[%d]`, fx.in[0])},
		{fx.task.ID, `{"a":1}`},
		{other.ID, `[1]`},
	} {
		if _, err := fx.d.Exec(`INSERT INTO findings(task_id, vulnclass, name, severity, summary, asset_ids)
VALUES ($1, '越权', '订单可遍历', 'high', '换个 id 就能看到别人的订单', $2::jsonb)`, row.task, row.ids); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = fx.d.Exec(`DELETE FROM findings WHERE task_id=$1`, other.ID) })
	rows, err := fx.exp.CoverageFindingsForTask(fx.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("应只返回当前任务的两条：%+v", rows)
	}
	for _, f := range rows {
		if f.Vulnclass != "越权" || f.Name != "订单可遍历" || f.Severity != "high" || f.Summary == "" {
			t.Fatalf("字段应原样带回：%+v", f)
		}
	}
	if len(rows[1].AssetIDs) != 1 || rows[1].AssetIDs[0] != fx.in[0] || len(rows[0].AssetIDs) != 0 {
		t.Fatalf("资产 id：一条是 [%d]（按 id 降序在第二条），一条解析不了按空：%+v", fx.in[0], rows)
	}
}

// 一条意图的活动统计：工具调用数（tool_use 行）与出错的工具结果数（tool_result 且 is_error）。
// worker 每次工具调用写两行（tool_use 与 tool_result），别把结果行也数成调用；不是工具的行两边都不算。
func TestActivityStatsForIntent(t *testing.T) {
	fx := newMatrixFixture(t)
	intent, err := fx.exp.AddIntent(map[string]any{"summary": "stats"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	for i, row := range []struct {
		kind    string
		tool    any
		isError bool
	}{
		{"tool_use", "Bash", false}, {"tool_use", "Bash", false}, {"tool_use", "Read", false},
		{"tool_result", "Bash", true}, {"tool_result", "Bash", false}, {"tool_result", "Read", false},
		{"text", "", false}, {"text", "", true}, {"tool_use", "", false},
	} {
		if _, err := fx.d.Exec(`INSERT INTO activity(exploration_id, node_id, worker, kind, tool, is_error, summary)
VALUES ($1, $2, 'worker-1', $3, $4, $5, $6)`, fx.task.ExplorationID, intent, row.kind, row.tool, row.isError, fmt.Sprintf("step %d", i)); err != nil {
			t.Fatal(err)
		}
	}
	calls, errs, err := fx.exp.ActivityStatsForIntent(intent)
	if err != nil || calls != 4 || errs != 1 {
		t.Fatalf("应是 4 次工具调用（3 次有名的 + 1 次没名的）、1 次出错：calls=%d errs=%d err=%v", calls, errs, err)
	}
	if calls, errs, err := fx.exp.ActivityStatsForIntent(intent + 1000000); err != nil || calls != 0 || errs != 0 {
		t.Fatalf("没有活动的意图应是 0 / 0：calls=%d errs=%d err=%v", calls, errs, err)
	}
}
