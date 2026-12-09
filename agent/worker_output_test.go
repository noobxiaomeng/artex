package agent

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// get_worker_output 必须从最新的一端取终态：单次 run 活动超过旧的固定 1000 行头窗口时，
// 终态 result 落在尾部；按 id 升序取头部窗口会把中途 text 当结论。
//
// 口径是「result 优先」：worker 收尾写完 result 之后，engine 的测绘预查还会用同一个 node
// 再写一条 text（id 更大），那条不能顶掉收尾结论；只有整条 work 从没写过 result 时才退回 text。
func TestGetWorkerOutputReadsNewestTerminal(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() }) // 先登记 → 最后执行：删行的 Cleanup 跑完才关库

	task, err := d.CreateTask("worker-output-tail", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	intent, err := store.AddIntent(map[string]any{"summary": "long work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	appendStep := func(kind, summary string) {
		t.Helper()
		if _, appendErr := store.AppendActivity(db.Activity{
			NodeID: &intent, Worker: "w", Kind: kind, Summary: summary, Detail: summary + " detail",
		}); appendErr != nil {
			t.Fatal(appendErr)
		}
	}
	// 1200 条中途 text，终态 result 在第 1201 行——超出旧的 1000 行头窗口。
	for i := range 1200 {
		appendStep("text", fmt.Sprintf("progress %d", i))
	}
	appendStep("result", "真正结论")

	tools := NewToolSet(store, "planner")
	input, _ := json.Marshal(map[string]any{"intent_id": intent})
	out := callReadJSON(t, tools.getWorkerOutput(), string(input)).(map[string]any)
	if out["final_text"] != "真正结论 detail" {
		t.Fatalf("应取尾部的 result 作为结论，而不是头窗口里的中途 text：%#v", out["final_text"])
	}

	// 收尾之后 engine 的测绘预查又写了一条 id 更大的 text：结论仍是 result。
	appendStep("text", "测绘产品的本地 PoC：#1 demo")
	out = callReadJSON(t, tools.getWorkerOutput(), string(input)).(map[string]any)
	if out["final_text"] != "真正结论 detail" {
		t.Fatalf("result 之后的 text 不能顶掉结论：%#v", out["final_text"])
	}

	// 重跑：新一轮的 result 更新，取新的那条。
	appendStep("result", "第二轮结论")
	out = callReadJSON(t, tools.getWorkerOutput(), string(input)).(map[string]any)
	if out["final_text"] != "第二轮结论 detail" {
		t.Fatalf("重跑后应取本轮 result：%#v", out["final_text"])
	}
}

// 整条 work 从没写过 result（进程崩在中途）：退回最新的 text，而不是「尚无输出」。
func TestGetWorkerOutputFallsBackToNewestText(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("worker-output-text", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	intent, err := store.AddIntent(map[string]any{"summary": "no result"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	for _, summary := range []string{"第一段说明", "最后一段说明"} {
		if _, appendErr := store.AppendActivity(db.Activity{
			NodeID: &intent, Worker: "w", Kind: "text", Summary: summary, Detail: summary + " detail",
		}); appendErr != nil {
			t.Fatal(appendErr)
		}
	}
	tools := NewToolSet(store, "planner")
	input, _ := json.Marshal(map[string]any{"intent_id": intent})
	out := callReadJSON(t, tools.getWorkerOutput(), string(input)).(map[string]any)
	if out["final_text"] != "最后一段说明 detail" {
		t.Fatalf("没有 result 时应取最新的 text：%#v", out["final_text"])
	}
}
