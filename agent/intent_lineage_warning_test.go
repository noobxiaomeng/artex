package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// failEdgeWrites 让 exploration_edges 的写入在库里报错，用来模拟「节点已提交、随后的
// 血缘边写失败」这条路径（AddNode 自带事务，Link 是之后的独立语句）。
// 触发器按 exploration_id + src_id 收窄：只让本用例这几条边失败，同批并行跑的
// db/server 包往 exploration_edges 插别的行不受影响（无 WHEN 的全局触发器会把
// 它们一起打红）。srcIDs 是「哪些上游节点的边要失败」——parent 循环用 fact id，
// origin 兜底分支用 origin fact id。
func failEdgeWrites(t *testing.T, d *db.DB, expID int64, srcIDs ...int64) {
	t.Helper()
	const name = "test_fail_exploration_edges"
	drop := func() {
		_, _ = d.Exec(`DROP TRIGGER IF EXISTS ` + name + ` ON exploration_edges`)
		_, _ = d.Exec(`DROP FUNCTION IF EXISTS ` + name + `()`)
	}
	drop()
	if _, err := d.Exec(`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'lineage-edge-write-failed'; END $$`); err != nil {
		t.Fatal(err)
	}
	parts := make([]string, len(srcIDs))
	for i, id := range srcIDs {
		parts[i] = fmt.Sprintf("NEW.src_id = %d", id)
	}
	if _, err := d.Exec(fmt.Sprintf(
		`CREATE TRIGGER %s BEFORE INSERT ON exploration_edges FOR EACH ROW
WHEN (NEW.exploration_id = %d AND (%s)) EXECUTE FUNCTION %s()`,
		name, expID, strings.Join(parts, " OR "), name)); err != nil {
		drop()
		t.Fatal(err)
	}
	t.Cleanup(drop)
}

// 上游血缘边写失败时，意图节点已经落库：函数不能再一声不响地回「intent created」，
// 否则 UI 图与 worker 的血缘视野里只剩一条没有上游的浮空意图，事后也无从重建。
// 现在单条回显里带警告、批量的 warnings 里带警告，节点本身仍算创建成功；而 Link 的
// 原始库错误（表名/约束名/SQLSTATE）只进日志、不进回显（与 impact.go 同口径）。
func TestAddIntentWarnsWhenLineageLinkFails(t *testing.T) {
	d := testDB(t)
	// 先登记关库、后登记清库：Cleanup 逆序执行，所以删任务/删触发器都在关库之前跑完
	// （trigger 不摘掉会连累后面所有用例的边写入）。
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("intent lineage warning", "warn when the edge write fails", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	fact, err := store.AddNode(db.KindFact, map[string]any{"summary": "已确认的事实"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := store.OriginFactID()
	if err != nil {
		t.Fatal(err)
	}
	if origin <= 0 {
		t.Fatal("任务起点没有 origin fact，无法覆盖 origin 兜底分支")
	}
	tools := NewToolSet(store, "planner")
	tools.SetTaskID(task.ID)

	// 两条上游边都让它写失败：parent 循环（fact）与不传 parent_ids 时的 origin 兜底分支。
	failEdgeWrites(t, d, task.ExplorationID, fact, origin)

	// 原始库错误不该随回显进 transcript / activity.detail。
	assertNoStoreErrorLeak := func(t *testing.T, text string) {
		t.Helper()
		for _, bad := range []string{"lineage-edge-write-failed", "exploration_edges", "SQLSTATE", "sql:", "pq:"} {
			if strings.Contains(text, bad) {
				t.Fatalf("Link 的原始库错误不该回给模型（含 %q）：%q", bad, text)
			}
		}
	}

	t.Run("单条：意图照样创建，回显里带警告", func(t *testing.T) {
		res, text := addIntentJSON(t, tools,
			fmt.Sprintf(`{"summary":"从事实派生一条方向","priority":5,"parent_ids":[%d]}`, fact))
		if res.IsError {
			t.Fatalf("节点已建，不该整体报错：%q", text)
		}
		if !strings.Contains(text, "intent created: ") {
			t.Fatalf("应当告诉模型意图已创建：%q", text)
		}
		if !strings.Contains(text, "血缘") {
			t.Fatalf("上游边没连上时必须带警告，实际 %q", text)
		}
		assertNoStoreErrorLeak(t, text)
	})

	t.Run("批量：警告进 warnings 字段，errors 里只有失败项", func(t *testing.T) {
		res, text := addIntentJSON(t, tools,
			fmt.Sprintf(`{"intents":[{"summary":"批量方向","priority":5,"parent_ids":[%d]}]}`, fact))
		if res.IsError {
			t.Fatalf("批量不该整体报错：%q", text)
		}
		var out struct {
			IDs      []int             `json:"ids"`
			Errors   map[string]string `json:"errors"`
			Warnings map[string]string `json:"warnings"`
		}
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatalf("返回不是 JSON：%v %q", err, text)
		}
		if len(out.IDs) != 1 || out.IDs[0] <= 0 {
			t.Fatalf("意图应创建成功：%v", out.IDs)
		}
		if !strings.Contains(out.Warnings["0"], "血缘") {
			t.Fatalf("批量的 warnings 里应带血缘警告，实际 %v", out.Warnings)
		}
		if _, bad := out.Errors["0"]; bad {
			t.Fatalf("成功项（id>0）不该出现在 errors 里：%v", out.Errors)
		}
		assertNoStoreErrorLeak(t, text)
	})

	// 不传 parent_ids 的顶层意图走的是 origin 兜底分支（len(parents)==0 → Link(origin,…)），
	// 它的错误拼接与 parent 循环同形。这条分支此前没有用例覆盖：把原始 err 拼回这里，
	// 上面两条子用例都不会红（正是 r2 指出的泄漏的一半）。
	t.Run("单条：不传 parent_ids，origin 兜底分支也不泄漏原始错误", func(t *testing.T) {
		res, text := addIntentJSON(t, tools, `{"summary":"顶层全新方向","priority":5}`)
		if res.IsError {
			t.Fatalf("节点已建，不该整体报错：%q", text)
		}
		if !strings.Contains(text, "intent created: ") {
			t.Fatalf("应当告诉模型意图已创建：%q", text)
		}
		if !strings.Contains(text, "血缘") {
			t.Fatalf("origin 边没连上时必须带警告，实际 %q", text)
		}
		assertNoStoreErrorLeak(t, text)
	})

	t.Run("批量：不传 parent_ids，origin 兜底分支的警告进 warnings 且不泄漏", func(t *testing.T) {
		res, text := addIntentJSON(t, tools, `{"intents":[{"summary":"批量顶层方向","priority":5}]}`)
		if res.IsError {
			t.Fatalf("批量不该整体报错：%q", text)
		}
		var out struct {
			IDs      []int             `json:"ids"`
			Errors   map[string]string `json:"errors"`
			Warnings map[string]string `json:"warnings"`
		}
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatalf("返回不是 JSON：%v %q", err, text)
		}
		if len(out.IDs) != 1 || out.IDs[0] <= 0 {
			t.Fatalf("意图应创建成功：%v", out.IDs)
		}
		if !strings.Contains(out.Warnings["0"], "血缘") {
			t.Fatalf("批量的 warnings 里应带 origin 边警告，实际 %v", out.Warnings)
		}
		if _, bad := out.Errors["0"]; bad {
			t.Fatalf("成功项（id>0）不该出现在 errors 里：%v", out.Errors)
		}
		assertNoStoreErrorLeak(t, text)
	})
}
