package db

import "testing"

// 工具执行历史的 LEFT JOIN 必须带 exploration_id：tool_use_id 只在一次探索内唯一，
// 跨任务撞上同一个 id 时，不带它会把行叉乘、把结果错配到别的调用，total 与返回行数也对不上。
func TestListCommandsJoinsWithinExploration(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	mkTask := func(desc string) *Task {
		t.Helper()
		task, err := d.CreateTask(desc, "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		return task
	}
	a, b := mkTask("commands join a"), mkTask("commands join b")
	sa, sb := d.Exploration(a.ExplorationID), d.Exploration(b.ExplorationID)
	const sharedID = "tool-use-shared-0001"
	add := func(s *ExplorationStore, tool, summary, detail, kind string) {
		t.Helper()
		if _, err := s.AppendActivity(Activity{Worker: "work#1", Kind: kind, Tool: tool,
			ToolUseID: sharedID, Summary: summary, Detail: detail}); err != nil {
			t.Fatal(err)
		}
	}
	// 两个探索里各有一对同 id 的 tool_use / tool_result（跨任务撞 id）。
	add(sa, "Bash", "a-use", `{"command":"id"}`, "tool_use")
	add(sa, "", "a-result", "uid=0", "tool_result")
	add(sb, "Bash", "b-use", `{"command":"whoami"}`, "tool_use")
	add(sb, "", "b-result", "root", "tool_result")

	rows, total, err := d.ListCommands(&a.ExplorationID, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 {
		t.Fatalf("total=%d 行数=%d，期望各 1（同 id 的另一条探索不该被叉乘进来）：%+v", total, len(rows), rows)
	}
	if rows[0].ExpID != a.ExplorationID || rows[0].Output != "uid=0" {
		t.Fatalf("结果应错配到本探索的那条调用：%+v", rows[0])
	}

	stats, err := d.ToolStats(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	var bash ToolStat
	for _, s := range stats {
		if s.Tool == "Bash" {
			bash = s
		}
	}
	if bash.Total != 2 || bash.Errors != 0 {
		t.Fatalf("Bash 的统计应是 2 次（两条 tool_use 各算一次，不叉乘）：%+v", bash)
	}
}

// 同一次探索内出现同 tool_use_id 的多条 tool_use / tool_result 时也不能叉乘：
// tool_use_id 由模型侧生成（不同模型常用 call_0 / call_1 这类序号），同一探索里两个
// worker 撞 id 就会让列表行数大于 tool_use 行数、total 与返回行数对不上、
// CommandRecord.ID 重复（前端 React key 重复）。每条 tool_use 只取一条结果。
func TestListCommandsHandlesDuplicateToolUseIDs(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("commands dup id", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	const dupID = "call_0"
	add := func(tool, summary, detail, kind string) {
		t.Helper()
		if _, err := s.AppendActivity(Activity{Worker: "work#1", Kind: kind, Tool: tool,
			ToolUseID: dupID, Summary: summary, Detail: detail}); err != nil {
			t.Fatal(err)
		}
	}
	// 同一探索内两对同 id 的 tool_use / tool_result。
	add("Bash", "use-1", `{"command":"id"}`, "tool_use")
	add("Bash", "use-2", `{"command":"whoami"}`, "tool_use")
	add("", "result-1", "uid=0", "tool_result")
	add("", "result-2", "root", "tool_result")

	rows, total, err := d.ListCommands(&task.ExplorationID, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(rows) != 2 {
		t.Fatalf("total=%d 行数=%d，期望各 2（同探索内同 id 不该叉乘）：%+v", total, len(rows), rows)
	}
	seen := map[int64]bool{}
	for _, r := range rows {
		if seen[r.ID] {
			t.Fatalf("CommandRecord.ID 重复（前端 React key 会撞）：%d", r.ID)
		}
		seen[r.ID] = true
	}
	// 缺关联键时的固有权衡（不是 bug，别改成按顺序一一配对）：tool_use 与 tool_result
	// 只靠 tool_use_id + exploration_id 关联，同探索内撞 id 时两者无法区分谁配谁；
	// 当前实现取 MIN(x.id)，因此两条 tool_use 都配到最早的那条 tool_result（uid=0）。
	// 这里把该行为钉成断言，避免后人误当缺陷「修」成 use-2 → root 的错配。
	for _, r := range rows {
		if r.Output != "uid=0" {
			t.Fatalf("同探索同 id 时两条 tool_use 都应按最早一条 tool_result 配对（Output 应为 uid=0，这是缺关联键时的固有取舍）：%+v", r)
		}
	}

	stats, err := d.ToolStats(&task.ExplorationID, "")
	if err != nil {
		t.Fatal(err)
	}
	var bash ToolStat
	for _, st := range stats {
		if st.Tool == "Bash" {
			bash = st
		}
	}
	if bash.Total != 2 || bash.Errors != 0 {
		t.Fatalf("Bash 的统计应是 2 次（两条 tool_use 各算一次，不叉乘）：%+v", bash)
	}
}
