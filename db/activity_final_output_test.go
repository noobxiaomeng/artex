package db

import (
	"fmt"
	"testing"
)

// 取「work 最终结论」的口径：**result 优先**（最新的那条 result），只有整条 work 从没写过
// result 时才退回最新的 text。两点都不能丢：
//   - 必须从最新的一端读：单次 run 活动超一个固定窗口时终态 result 落在尾部，
//     按 id 升序取头部窗口会把它切掉、把中途 text 当结论；
//   - result 优先不能退化成「result/text 里 id 最大的那条」：worker 收尾写 result 之后，
//     engine 的测绘预查还会用同一个 node 再写一条 text（id 更大），取最大 id 会把
//     PoC 摘要当成 worker 的收尾结论。
func TestActivityFinalOutputPrefersResult(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() }) // 先登记 → 最后执行：删行的 Cleanup 跑完才关库

	expID, err := d.CreateExploration("test", "final output")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	store := d.Exploration(expID)
	intentID, err := store.AddIntent(map[string]any{"summary": "long run"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	appendStep := func(node int64, kind, summary string) int64 {
		t.Helper()
		id, appendErr := store.AppendActivity(Activity{
			NodeID: &node, Worker: "worker", Kind: kind, Summary: summary, Detail: summary + " detail",
		})
		if appendErr != nil {
			t.Fatal(appendErr)
		}
		return id
	}

	// 1200 条中途 text，终态 result 落在第 1201 行——超出旧实现固定 1000 行的头窗口。
	for i := range 1200 {
		appendStep(intentID, "text", fmt.Sprintf("progress %d", i))
	}
	resultID := appendStep(intentID, "result", "真正结论")
	if err := store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}

	got, err := store.ActivityFinalOutput(intentID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ID != resultID || got.Kind != "result" {
		t.Fatalf("超长 run 的终态应取到尾部的 result：%+v", got)
	}

	// 收尾之后又写了一条 id 更大的 text（engine 的测绘预查事实就是这样写的）：
	// 结论仍是 result，不能被这条 text 顶掉。
	appendStep(intentID, "text", "测绘产品的本地 PoC：#1 …")
	got, err = store.ActivityFinalOutput(intentID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ID != resultID || got.Kind != "result" {
		t.Fatalf("result 之后的中途 text 不能顶掉结论：%+v", got)
	}

	// 重跑：新一轮的 result 比上一轮新，取新的那条。
	secondResultID := appendStep(intentID, "result", "第二轮结论")
	got, err = store.ActivityFinalOutput(intentID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ID != secondResultID {
		t.Fatalf("重跑后应取本轮 result：%+v", got)
	}

	// 整条 work 从没写过 result（进程崩在中途）：退回最新的 text。
	noResultID, err := store.AddIntent(map[string]any{"summary": "no result"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	appendStep(noResultID, "text", "第一段说明")
	lastTextID := appendStep(noResultID, "text", "最后一段说明")
	got, err = store.ActivityFinalOutput(noResultID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ID != lastTextID || got.Kind != "text" {
		t.Fatalf("没有 result 时应取最新的 text：%+v", got)
	}

	// 没有 output 的意图：返回 nil，不是别的意图的残留。
	otherID, err := store.AddIntent(map[string]any{"summary": "silent"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	appendStep(otherID, "thinking", "只有思考")
	if got, err = store.ActivityFinalOutput(otherID); err != nil || got != nil {
		t.Fatalf("没有 result/text 的意图应返回 nil：%+v err=%v", got, err)
	}

	// 继承侧同一口径：终态门控与 result 优先都在（收尾之后又写了 id 更大的 text，仍取 result）。
	appendStep(intentID, "text", "测绘预查事实（继承侧也不该顶掉结论）")
	got, err = store.ActivityFinalOutputForTerminalIntent(intentID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ID != secondResultID {
		t.Fatalf("继承变体应取本轮 result：%+v", got)
	}
	if err := store.SetIntentState(intentID, "running"); err != nil {
		t.Fatal(err)
	}
	if got, err = store.ActivityFinalOutputForTerminalIntent(intentID); err != nil || got != nil {
		t.Fatalf("非终态意图不应漏出终态：%+v err=%v", got, err)
	}
}

// ActivityTrace 的摘要流窗口也必须取最新的一段（旧实现取最早的 n 行），返回顺序仍是升序。
func TestActivityTraceWindowIsNewestSteps(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })

	expID, err := d.CreateExploration("test", "trace tail")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	store := d.Exploration(expID)
	intentID, err := store.AddIntent(map[string]any{"summary": "long trace"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i := range 10 {
		id, appendErr := store.AppendActivity(Activity{
			NodeID: &intentID, Worker: "worker", Kind: "tool_use", Tool: "HTTP", Summary: fmt.Sprintf("step %d", i),
		})
		if appendErr != nil {
			t.Fatal(appendErr)
		}
		ids = append(ids, id)
	}
	trace, err := store.ActivityTrace(intentID, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(trace) != 3 {
		t.Fatalf("应返回 3 步：%+v", trace)
	}
	want := ids[7:]
	for i, a := range trace {
		if a.ID != want[i] {
			t.Fatalf("摘要流应是最新 3 步、按升序返回：got %v want %v", traceIDs(trace), want)
		}
	}
}

func traceIDs(acts []Activity) []int64 {
	out := make([]int64, len(acts))
	for i, a := range acts {
		out[i] = a.ID
	}
	return out
}
